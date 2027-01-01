/*
 * s90_dim_altscreen_svc.c
 *
 * Head-Unit IHU v3.2 (SWLM = 32326220 AA, WinCE 7.00 Build 2824) Left 12.3" DIM
 * CarPlay altScreen (`streamType = 111` -> `OMX.RENESAS.VIDEO.DECODER.H264` -> `DU1 640x480`)
 * Sideload Client/Daemon.
 *
 * Implements all 4 mandatory real-car engineering gates:
 *   - Gate 1 (Binary Fingerprint Hard Lock): Dynamically loads `toolhelp.dll` and verifies
 *     `DiPO.exe` (`CRC32 == 0x97269BC9`, `CODE_SUM == 0x4971FD1F`, `VA 0x0003268C == 0xE1A0C00D`)
 *     and `DipoClient.dll` (`CRC32 == 0x5190434B`, 42-span `FNV-1a == 0x9962823B`, and real function
 *     entry ARM32 prologues at `RVA 0x01FB8/0x02E70/0x730E8/0x74540/0x7956C/0x74E2C`).
 *     Aborts with zero memory writes on any mismatch.
 *   - Gate 2 (OEM Half-Screen Hijack Shield): Pre-claims `DiPO.exe` `0x000D03A8 -> [screen + 0x1C] = 3`
 *     (`OWNER_PHONE`) during handshake (`sessionState >= 2`) so `modesChangedCB` skips
 *     `requestApplicationScreenChange(true)`.
 *   - Gate 3 (`DipoClient.dll` AltScreen Descriptor + Rate-Limited Nested IDR Watchdog):
 *     Validates Apple CarPlay iOS 17+ `CarKit` compliant `altScreen` schema (`enabledFeatures`,
 *     `uuid = b8000000-5056-4d41-8000-0000000000b8`, `640x384@30fps`, `features = 0`, safeArea
 *     `448x352@(96,16)`, without invalid `viewAreaUuid`) and emits nested
 *     `{"type":"forceKeyFrame","params":{"uuid":"...","displayUUID":"..."}}` capped at 4 pokes/stream.
 *   - Gate 4 (Background `state=2/6/7` Keep-Alive + `OMX VCP3` NV12 `0x15` + Physical DDR `DU1` Lease):
 *     Responds to `QtVictoriaIF` hidden states `state=2/6/7` with `ReportWillSetWidgetStateCompleted(1)`
 *     + `ReportDidSetWidgetStateCompleted(1 = NoDraw)` WITHOUT calling `exit`; decodes AVCC/Annex-B H.264
 *     from `Local\S90DimAltScreen111IPC` via `OMX.RENESAS.VIDEO.DECODER.H264` (`NV12 = 0x15`,
 *     `0x7F005000 StoreUnit=0`, `0x7F004000 bReorder=0`) into off-screen R-Car H2 physical DDR3
 *     (`[0x40000000, 0xC0000000)`) surfaces allocated via `NGFX_CreatePixmapSurface` +
 *     `PhysicalMemory.dll`; flips `DTD1:` `0x1B6/0x1B7` only AFTER frame render completes; atomically
 *     restores stock `DU1` plane on stream end, `OnTerminateRequest`, or residual `data\plane.own`.
 */

#include "ihu32_dim_sideload_abi.h"
#include "s90_omx_du1_renderer.h"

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

typedef struct {
    DWORD DebugInfo;
    LONG  LockCount;
    LONG  RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    DWORD SpinCount;
} WINCE_CRITICAL_SECTION;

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
typedef LPVOID (*PFN_VirtualAlloc)(LPVOID, DWORD, DWORD, DWORD);
typedef BOOL   (*PFN_VirtualFree)(LPVOID, DWORD, DWORD);
typedef HANDLE (*PFN_LoadKernelLibrary)(const WCHAR *);
typedef BOOL   (*PFN_KernelLibIoControl)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, DWORD *);
typedef void   (*PFN_InitializeCriticalSection)(WINCE_CRITICAL_SECTION *);
typedef void   (*PFN_DeleteCriticalSection)(WINCE_CRITICAL_SECTION *);
typedef void   (*PFN_EnterCriticalSection)(WINCE_CRITICAL_SECTION *);
typedef void   (*PFN_LeaveCriticalSection)(WINCE_CRITICAL_SECTION *);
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
typedef int      (*PFN_NGFX_GetSurfaceInfo)(int surface_kind, unsigned idx, uint32_t out_info[6]);
typedef void    *(*PFN_NGFX_CreatePixmapSurface)(int width, int height, uint32_t out_info[8]);
typedef void    *(*PFN_NGFX_DeletePixmapSurface)(void *surface);
typedef uint32_t (*PFN_NSurface_GetPhysAddr)(void *surface);

/* `libomxr_core.dll` */
typedef int (*PFN_OMX_Init)(void);
typedef int (*PFN_OMX_Deinit)(void);
typedef int (*PFN_OMX_GetHandle)(OmxComponent **pHandle, const char *cComponentName, void *pAppData, void *pCallBacks);
typedef int (*PFN_OMX_FreeHandle)(OmxComponent *hComponent);
typedef int (*PFN_OMXR_SetLogMode)(uint32_t mode);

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

/* `ws2.dll` Winsock2 dynamic pointers (NEVER static-imported in PE `.idata`!) */
typedef uintptr_t WINCE_SOCKET;
#define WINCE_INVALID_SOCKET        ((WINCE_SOCKET)(~0u))
#define WINCE_AF_INET               2
#define WINCE_AF_INET6              23
#define WINCE_SOCK_DGRAM            2
#define WINCE_IPPROTO_UDP           17
#define WINCE_SOL_SOCKET            0xFFFF
#define WINCE_SO_REUSEADDR          0x0004
#define WINCE_IPPROTO_IPV6          41
#define WINCE_IPV6_V6ONLY           27
#define WINCE_FIONBIO               0x8004667Eu

typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
} WINCE_SOCKADDR_IN;

typedef struct {
    uint16_t sin6_family;
    uint16_t sin6_port;
    uint32_t sin6_flowinfo;
    uint8_t  sin6_addr[16];
    uint32_t sin6_scope_id;
} WINCE_SOCKADDR_IN6;

typedef int          (*PFN_WSAStartup)(WORD, LPVOID);
typedef int          (*PFN_WSACleanup)(void);
typedef WINCE_SOCKET (*PFN_ws2_socket)(int, int, int);
typedef int          (*PFN_ws2_bind)(WINCE_SOCKET, const void *, int);
typedef int          (*PFN_ws2_setsockopt)(WINCE_SOCKET, int, int, const void *, int);
typedef int          (*PFN_ws2_ioctlsocket)(WINCE_SOCKET, uint32_t, uint32_t *);
typedef int          (*PFN_ws2_recvfrom)(WINCE_SOCKET, void *, int, int, void *, int *);
typedef int          (*PFN_ws2_closesocket)(WINCE_SOCKET);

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
    PFN_VirtualAlloc            VirtualAlloc;
    PFN_VirtualFree             VirtualFree;
    PFN_LoadKernelLibrary       LoadKernelLibrary;
    PFN_KernelLibIoControl      KernelLibIoControl;
    PFN_InitializeCriticalSection InitializeCriticalSection;
    PFN_DeleteCriticalSection   DeleteCriticalSection;
    PFN_EnterCriticalSection    EnterCriticalSection;
    PFN_LeaveCriticalSection    LeaveCriticalSection;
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
    PFN_NGFX_CreatePixmapSurface NGFX_CreatePixmapSurface;
    PFN_NGFX_DeletePixmapSurface NGFX_DeletePixmapSurface;
    PFN_NSurface_GetPhysAddr     NSurface_GetPhysAddr;

    HMODULE hOmxCore;
    PFN_OMX_Init                 OMX_Init;
    PFN_OMX_Deinit               OMX_Deinit;
    PFN_OMX_GetHandle            OMX_GetHandle;
    PFN_OMX_FreeHandle           OMX_FreeHandle;
    PFN_OMXR_SetLogMode          OMXR_SetLogMode;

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

    HMODULE hWs2;
    PFN_WSAStartup               WSAStartup;
    PFN_WSACleanup               WSACleanup;
    PFN_ws2_socket               ws2_socket;
    PFN_ws2_bind                 ws2_bind;
    PFN_ws2_setsockopt           ws2_setsockopt;
    PFN_ws2_ioctlsocket          ws2_ioctlsocket;
    PFN_ws2_recvfrom             ws2_recvfrom;
    PFN_ws2_closesocket          ws2_closesocket;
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

/* Real-time `S90TBT1` (`0x31544254`) UDP `:55204` telemetry receiver & Micro-HUD state */
static int                     g_wsa_started    = 0;
static WINCE_SOCKET            g_tbt_sock6      = WINCE_INVALID_SOCKET;
static WINCE_SOCKET            g_tbt_sock4      = WINCE_INVALID_SOCKET;
static S90Tbt1Packet           g_latest_tbt;
static uint32_t                g_last_tbt_tick  = 0u;
static int                     g_have_tbt       = 0;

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
    RESOLVE_SYM(h, OpenProcess,               "OpenProcess");
    RESOLVE_SYM(h, ReadProcessMemory,         "ReadProcessMemory");
    RESOLVE_SYM(h, WriteProcessMemory,        "WriteProcessMemory");
    RESOLVE_SYM(h, VirtualAlloc,              "VirtualAlloc");
    RESOLVE_SYM(h, VirtualFree,               "VirtualFree");
    RESOLVE_SYM(h, LoadKernelLibrary,         "LoadKernelLibrary");
    RESOLVE_SYM(h, KernelLibIoControl,        "KernelLibIoControl");
    RESOLVE_SYM(h, InitializeCriticalSection, "InitializeCriticalSection");
    RESOLVE_SYM(h, DeleteCriticalSection,     "DeleteCriticalSection");
    RESOLVE_SYM(h, EnterCriticalSection,      "EnterCriticalSection");
    RESOLVE_SYM(h, LeaveCriticalSection,      "LeaveCriticalSection");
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

/* Verify all 6 real ARM32 function entry prologues & 42-span FNV-1a code hash in `DipoClient.dll` */
static int ihu_verify_dipoclient_hook_prologues(HANDLE hDipoProc, uintptr_t cli_base) {
    static const struct {
        uint32_t rva;
        uint32_t expected_insn;
    } kPrologues[6] = {
        { DIPOCLIENT_RVA_SERVER_COPY_PROP,     DIPOCLIENT_INSN_01FB8 },
        { DIPOCLIENT_RVA_SETUP_STREAMS_ENTRY,  DIPOCLIENT_INSN_02E70 },
        { DIPOCLIENT_RVA_REQUEST_UI,           DIPOCLIENT_INSN_730E8 },
        { DIPOCLIENT_RVA_DELEGATE_COPY_PROP,   DIPOCLIENT_INSN_74540 },
        { DIPOCLIENT_RVA_DELEGATE_SESS_CREATE, DIPOCLIENT_INSN_7956C },
        { DIPOCLIENT_RVA_DELEGATE_SETUP,       DIPOCLIENT_INSN_74E2C }
    };
    static const struct {
        uint32_t rva;
        uint32_t words;
    } kCodeSpans[42] = {
        { 0x010D4u,  5u }, { 0x016F4u, 13u }, { 0x06B38u,  5u }, { 0x07570u, 17u },
        { 0x08070u,  6u }, { 0x15C8Cu,  5u }, { 0x15E88u, 26u }, { 0x1604Cu,  8u },
        { 0x161DCu, 20u }, { 0x74540u,  6u }, { 0x74E2Cu,  4u }, { 0x7956Cu,  8u },
        { 0x79684u, 12u }, { 0x0994Cu,  3u }, { 0x1CA60u,  9u }, { 0x1CAD4u,  8u },
        { 0x1CAF8u,  1u }, { 0x1CA5Cu,  1u }, { 0x26160u,  9u }, { 0x26118u, 10u },
        { 0x2762Cu, 12u }, { 0x1C6D0u,  9u }, { 0x1C768u,  1u }, { 0x1C720u,  9u },
        { 0x1C614u,  1u }, { 0x25D54u, 11u }, { 0x1CCA4u, 11u }, { 0x1C5E4u,  1u },
        { 0x0BEF0u,  4u }, { 0x543E4u,  6u }, { 0x18580u,  6u }, { 0x0C248u, 14u },
        { 0x2ADD0u,  9u }, { 0x2A864u,  8u }, { 0x2AA70u, 11u }, { 0x2C264u,  3u },
        { 0x2C878u,  9u }, { 0x2C920u,  8u }, { 0x2CAF0u,  6u }, { 0x0E470u,  6u },
        { 0x13204u, 58u }, { 0x16BA8u, 59u }
    };
    uint32_t span_buf[64];
    uint32_t fnv = 0x811C9DC5u;
    uint32_t dipo_notify_word = 0u;
    DWORD got = 0u;
    size_t i, k;

    if (!g_api.ReadProcessMemory || !hDipoProc || !cli_base) return 0;

    if (!g_api.ReadProcessMemory(
            hDipoProc,
            (LPCVOID)(uintptr_t)DIPO_VA_NOTIFY_MODES_CHANGED,
            &dipo_notify_word,
            4u,
            &got) || got != 4u || dipo_notify_word != DIPO_INSN_NOTIFY_MODES_CHANGED) {
        ihu_log_line("gate1", "ABORT: DiPO.exe notifyModesChanged prologue mismatch");
        return 0;
    }

    for (i = 0u; i < 6u; ++i) {
        uint32_t word = 0u;
        LPCVOID addr = (LPCVOID)(cli_base + (uintptr_t)kPrologues[i].rva);
        if (!g_api.ReadProcessMemory(hDipoProc, addr, &word, sizeof(word), &got) ||
            got != sizeof(word) || word != kPrologues[i].expected_insn) {
            ihu_log_line("gate1", "ABORT: DipoClient.dll real function entry prologue mismatch");
            return 0;
        }
    }

    for (i = 0u; i < 42u; ++i) {
        DWORD need = (DWORD)(kCodeSpans[i].words * 4u);
        LPCVOID addr = (LPCVOID)(cli_base + (uintptr_t)kCodeSpans[i].rva);
        if (!g_api.ReadProcessMemory(hDipoProc, addr, span_buf, need, &got) || got != need) {
            ihu_log_line("gate1", "ABORT: DipoClient.dll 42-span read failed");
            return 0;
        }
        for (k = 0u; k < kCodeSpans[i].words; ++k) {
            fnv = (fnv ^ span_buf[k]) * 0x01000193u;
        }
    }
    if (fnv != DIPOCLIENT_EXPECTED_42SPAN_FNV1A) {
        ihu_log_line("gate1", "ABORT: DipoClient.dll 42-span FNV-1a mismatch (expected 0x9962823B)");
        return 0;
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
 * Gate 3: `DipoClient.dll` AltScreen Hook Descriptor & Rate-Limited IDR Watchdog
 * ------------------------------------------------------------------------- */

__attribute__((used))
const char kForceKeyFrameJsonTemplate[] =
    "{\"type\":\"forceKeyFrame\",\"params\":{\"uuid\":\"%s\",\"displayUUID\":\"%s\"}}";

static void ihu_build_force_keyframe_json(char *out_buf, size_t cap, const char *display_uuid) {
    const char *tmpl = kForceKeyFrameJsonTemplate;
    char *p = out_buf;
    char *end = out_buf + cap - 1;
    while (*tmpl && p < end) {
        if (tmpl[0] == '%' && tmpl[1] == 's') {
            p = ihu_append_str(p, end, display_uuid);
            tmpl += 2;
        } else {
            *p++ = *tmpl++;
        }
    }
    *p = '\0';
}

static void ihu_trigger_altscreen_force_keyframe(const char *reason) {
    uint32_t now_ms = g_api.GetTickCount ? g_api.GetTickCount() : 0u;
    char log_msg[200];
    char *p = log_msg;
    char *end = log_msg + sizeof(log_msg) - 1;

    if (!g_ipc) return;
    if (g_idr_wd.session_poke_count >= ALTSCREEN_IDR_MAX_POKES_PER_STREAM) {
        return;
    }
    if (g_idr_wd.force_keyframe_sent_count > 0u &&
        (now_ms - g_idr_wd.last_force_keyframe_ms) < ALTSCREEN_IDR_RETRY_COOLDOWN_MS) {
        return;
    }

    ihu_append_str(
        g_ipc->target_display_uuid,
        g_ipc->target_display_uuid + sizeof(g_ipc->target_display_uuid),
        ALTSCREEN_DISPLAY_UUID
    );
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
    g_idr_wd.session_poke_count += 1u;
    g_idr_wd.last_force_keyframe_ms = now_ms;
    g_idr_wd.awaiting_idr = 1u;

    p = ihu_append_str(p, end, "forceKeyFrame(" ALTSCREEN_DISPLAY_UUID ") seq=");
    p = ihu_append_u32(p, end, g_ipc->force_keyframe_req_seq);
    p = ihu_append_str(p, end, " reason=");
    p = ihu_append_str(p, end, reason);
    ihu_log_line("gate3-idr", log_msg);
}

static int ihu_init_altscreen_ipc_mailbox(void) {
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
        g_idr_wd.attached_existing_session = 1u;
        g_idr_wd.last_seen_generation = g_ipc->session_generation;
        g_idr_wd.session_poke_count = 0u;
        ihu_trigger_altscreen_force_keyframe("reattached_existing_stream111_session");
    } else {
        memset(g_ipc, 0, __builtin_offsetof(S90DimAltScreenIpcBlock, h264_ring));
        g_ipc->magic = S90_ALTSCREEN_IPC_MAGIC;
        g_ipc->hook_abi_version = 4u;
        g_ipc->dipo_crc32 = DIPO_EXE_EXPECTED_CRC32;
        g_ipc->dipo_code_sum = DIPO_EXE_EXPECTED_CODE_SUM;
        g_ipc->dipoclient_crc32 = DIPOCLIENT_EXPECTED_CRC32;
        g_ipc->dipoclient_fnv1a_42 = DIPOCLIENT_EXPECTED_42SPAN_FNV1A;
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

/* Embedded read-only ABI & protocol table retained in `.text`/`.rodata` for runtime & forensic audit */
typedef struct {
    uint32_t dipo_crc32;
    uint32_t dipo_code_sum;
    uint32_t dipo_notify_modes_va;
    uint32_t dipoclient_crc32;
    uint32_t dipoclient_fnv1a_42;
    uint32_t dipo_screen_va;
    uint32_t dipo_iat_request_ui_va;
    uint32_t rva_server_copy_prop;
    uint32_t rva_setup_streams_entry;
    uint32_t rva_request_ui;
    uint32_t hook_rva_copy_prop;
    uint32_t hook_rva_sess_created;
    uint32_t hook_rva_sess_setup;
    uint32_t dtd1_ioctl_version;
    uint32_t dtd1_ioctl_write_atomic;
    uint32_t dtd1_ioctl_read_reg;
    uint32_t du1_stock_phys0_hint;
    uint32_t du1_stock_phys1_hint;
    uint32_t omx_idx_video_reorder;
    uint32_t omx_idx_stream_unit;
    uint32_t tbt1_magic;
    uint32_t idr_pframe_limit;
} S90DimSideloadAbiManifest;

__attribute__((used))
const S90DimSideloadAbiManifest g_ihu32_dim_abi_manifest = {
    DIPO_EXE_EXPECTED_CRC32,            /* 0x97269BC9 */
    DIPO_EXE_EXPECTED_CODE_SUM,         /* 0x4971FD1F */
    DIPO_VA_NOTIFY_MODES_CHANGED,       /* 0x0003268C */
    DIPOCLIENT_EXPECTED_CRC32,          /* 0x5190434B */
    DIPOCLIENT_EXPECTED_42SPAN_FNV1A,   /* 0x9962823B */
    DIPO_VA_G_APP_SCREEN,               /* 0x000D03A8 */
    DIPO_VA_IAT_REQUEST_UI,             /* 0x000BF124 */
    DIPOCLIENT_RVA_SERVER_COPY_PROP,    /* 0x00001FB8 */
    DIPOCLIENT_RVA_SETUP_STREAMS_ENTRY, /* 0x00002E70 */
    DIPOCLIENT_RVA_REQUEST_UI,          /* 0x000730E8 */
    DIPOCLIENT_RVA_DELEGATE_COPY_PROP,  /* 0x00074540 */
    DIPOCLIENT_RVA_DELEGATE_SESS_CREATE,/* 0x0007956C */
    DIPOCLIENT_RVA_DELEGATE_SETUP,      /* 0x00074E2C */
    DTD1_IOCTL_CHECK_VERSION,           /* 0x12090003 */
    DTD1_IOCTL_WRITE_REGS_ATOMIC,       /* 0x80000008 */
    DTD1_IOCTL_READ_REG,                /* 0x8000000C */
    DIM_DU1_STOCK_PHYS0_HINT,           /* 0x80700000 */
    DIM_DU1_STOCK_PHYS1_HINT,           /* 0x8082C000 */
    OMXR_MC_INDEX_PARAM_VIDEO_REORDER,  /* 0x7F004000 */
    OMXR_MC_INDEX_PARAM_STREAM_UNIT,    /* 0x7F005000 */
    S90_TBT1_MAGIC,                     /* 0x31544254 */
    ALTSCREEN_IDR_PFRAME_STARVE_LIMIT   /* 15 */
};

__attribute__((used))
const char kAltScreenHookSpecBanner[] =
    "extendedFeatures=[\"altScreen\",\"viewAreas\"];"
    "enabledFeatures=[\"altScreen\",\"viewAreas\"];"
    "display1=640x384@30fps;type=111;features=0;safeRect=448x352@(96,16);"
    "url=" ALTSCREEN_CLUSTER_URL ";"
    "uuid=" ALTSCREEN_DISPLAY_UUID ";"
    "streamType=111;tbtUdp=55204;omx=" OMXR_H264_DECODER_COMPONENT_NAME;

/* -------------------------------------------------------------------------
 * Gate 3B: Dynamic `ws2.dll` `S90TBT1` UDP `:55204` Receiver & BMW iDrive 8.5
 *          Translucent `448x38` Micro-HUD Lane/Countdown Top Ribbon Renderer
 * ------------------------------------------------------------------------- */

static uint16_t ihu_htons16(uint16_t v) {
    return (uint16_t)(((v & 0x00FFu) << 8) | ((v >> 8) & 0x00FFu));
}

static void ihu_init_tbt_udp_receiver(void) {
    uint8_t wsa_data[432];
    HMODULE h;
    uint16_t port_be = ihu_htons16((uint16_t)S90_TBT1_UDP_PORT);

    if (g_tbt_sock6 != WINCE_INVALID_SOCKET || g_tbt_sock4 != WINCE_INVALID_SOCKET) {
        return;
    }
    h = __imp_LoadLibraryW(L"ws2.dll");
    if (!h) {
        return;
    }
    g_api.hWs2            = h;
    g_api.WSAStartup      = (PFN_WSAStartup)(uintptr_t)__imp_GetProcAddressA(h, "WSAStartup");
    g_api.WSACleanup      = (PFN_WSACleanup)(uintptr_t)__imp_GetProcAddressA(h, "WSACleanup");
    g_api.ws2_socket      = (PFN_ws2_socket)(uintptr_t)__imp_GetProcAddressA(h, "socket");
    g_api.ws2_bind        = (PFN_ws2_bind)(uintptr_t)__imp_GetProcAddressA(h, "bind");
    g_api.ws2_setsockopt  = (PFN_ws2_setsockopt)(uintptr_t)__imp_GetProcAddressA(h, "setsockopt");
    g_api.ws2_ioctlsocket = (PFN_ws2_ioctlsocket)(uintptr_t)__imp_GetProcAddressA(h, "ioctlsocket");
    g_api.ws2_recvfrom    = (PFN_ws2_recvfrom)(uintptr_t)__imp_GetProcAddressA(h, "recvfrom");
    g_api.ws2_closesocket = (PFN_ws2_closesocket)(uintptr_t)__imp_GetProcAddressA(h, "closesocket");

    if (!g_api.WSAStartup || !g_api.ws2_socket || !g_api.ws2_bind ||
        !g_api.ws2_ioctlsocket || !g_api.ws2_recvfrom || !g_api.ws2_closesocket) {
        return;
    }
    memset(wsa_data, 0, sizeof(wsa_data));
    if (g_api.WSAStartup(0x0202u, wsa_data) != 0) {
        return;
    }
    g_wsa_started = 1;

    /* 1. IPv6 link-local / dual-stack UDP :55204 (`usb0` CDC-NCM `fe80::...`) */
    g_tbt_sock6 = g_api.ws2_socket(WINCE_AF_INET6, WINCE_SOCK_DGRAM, WINCE_IPPROTO_UDP);
    if (g_tbt_sock6 != WINCE_INVALID_SOCKET) {
        WINCE_SOCKADDR_IN6 sa6;
        int one = 1;
        int zero = 0;
        uint32_t nb = 1u;
        if (g_api.ws2_setsockopt) {
            (void)g_api.ws2_setsockopt(g_tbt_sock6, WINCE_SOL_SOCKET, WINCE_SO_REUSEADDR, &one, 4);
            (void)g_api.ws2_setsockopt(g_tbt_sock6, WINCE_IPPROTO_IPV6, WINCE_IPV6_V6ONLY, &zero, 4);
        }
        (void)g_api.ws2_ioctlsocket(g_tbt_sock6, WINCE_FIONBIO, &nb);
        memset(&sa6, 0, sizeof(sa6));
        sa6.sin6_family = (uint16_t)WINCE_AF_INET6;
        sa6.sin6_port   = port_be;
        if (g_api.ws2_bind(g_tbt_sock6, &sa6, (int)sizeof(sa6)) != 0) {
            g_api.ws2_closesocket(g_tbt_sock6);
            g_tbt_sock6 = WINCE_INVALID_SOCKET;
        }
    }

    /* 2. IPv4 UDP :55204 companion socket (handles split IPv4/IPv6 stacks cleanly) */
    g_tbt_sock4 = g_api.ws2_socket(WINCE_AF_INET, WINCE_SOCK_DGRAM, WINCE_IPPROTO_UDP);
    if (g_tbt_sock4 != WINCE_INVALID_SOCKET) {
        WINCE_SOCKADDR_IN sa4;
        int one = 1;
        uint32_t nb = 1u;
        if (g_api.ws2_setsockopt) {
            (void)g_api.ws2_setsockopt(g_tbt_sock4, WINCE_SOL_SOCKET, WINCE_SO_REUSEADDR, &one, 4);
        }
        (void)g_api.ws2_ioctlsocket(g_tbt_sock4, WINCE_FIONBIO, &nb);
        memset(&sa4, 0, sizeof(sa4));
        sa4.sin_family = (uint16_t)WINCE_AF_INET;
        sa4.sin_port   = port_be;
        if (g_api.ws2_bind(g_tbt_sock4, &sa4, (int)sizeof(sa4)) != 0) {
            g_api.ws2_closesocket(g_tbt_sock4);
            g_tbt_sock4 = WINCE_INVALID_SOCKET;
        }
    }

    if (g_tbt_sock6 != WINCE_INVALID_SOCKET || g_tbt_sock4 != WINCE_INVALID_SOCKET) {
        ihu_log_line("tbt-udp", "bound non-blocking S90TBT1 (0x31544254) UDP :55204 telemetry receiver");
    }
}

static void ihu_close_tbt_udp_receiver(void) {
    if (g_tbt_sock6 != WINCE_INVALID_SOCKET && g_api.ws2_closesocket) {
        g_api.ws2_closesocket(g_tbt_sock6);
        g_tbt_sock6 = WINCE_INVALID_SOCKET;
    }
    if (g_tbt_sock4 != WINCE_INVALID_SOCKET && g_api.ws2_closesocket) {
        g_api.ws2_closesocket(g_tbt_sock4);
        g_tbt_sock4 = WINCE_INVALID_SOCKET;
    }
    if (g_wsa_started && g_api.WSACleanup) {
        g_api.WSACleanup();
        g_wsa_started = 0;
    }
}

static int ihu_validate_s90_tbt1_packet(const S90Tbt1Packet *pkt) {
    uint32_t expected_crc;
    if (!pkt) return 0;
    if (pkt->magic != S90_TBT1_MAGIC ||
        pkt->version != S90_TBT1_VERSION ||
        pkt->payload_bytes != (uint16_t)sizeof(S90Tbt1Packet)) {
        return 0;
    }
    expected_crc = ihu_crc32_update(0u, (const uint8_t *)pkt, sizeof(S90Tbt1Packet) - 4u);
    return (expected_crc == pkt->crc32) ? 1 : 0;
}

static void ihu_accept_tbt_packet(const S90Tbt1Packet *pkt) {
    uint32_t now_ms = g_api.GetTickCount ? g_api.GetTickCount() : 0u;
    memcpy(&g_latest_tbt, pkt, sizeof(S90Tbt1Packet));
    g_last_tbt_tick = now_ms;
    g_have_tbt = 1;
    if (g_ipc) {
        memcpy(&g_ipc->latest_tbt, pkt, sizeof(S90Tbt1Packet));
        g_ipc->last_tbt_rx_tick_ms = now_ms;
        g_ipc->tbt_packets_accepted += 1u;
    }
}

static void ihu_drain_single_tbt_socket(WINCE_SOCKET s) {
    uint8_t rx_buf[256];
    int iter;
    if (s == WINCE_INVALID_SOCKET || !g_api.ws2_recvfrom) return;
    for (iter = 0; iter < 16; ++iter) {
        int got = g_api.ws2_recvfrom(s, rx_buf, (int)sizeof(rx_buf), 0, NULL, NULL);
        if (got <= 0) break;
        if (got == (int)sizeof(S90Tbt1Packet)) {
            S90Tbt1Packet cand;
            memcpy(&cand, rx_buf, sizeof(cand));
            if (ihu_validate_s90_tbt1_packet(&cand)) {
                ihu_accept_tbt_packet(&cand);
            }
        }
    }
}

static void ihu_poll_tbt_udp_telemetry(void) {
    ihu_drain_single_tbt_socket(g_tbt_sock6);
    ihu_drain_single_tbt_socket(g_tbt_sock4);

    /* Also accept valid shared-memory S90TBT1 updates injected via Local\S90DimAltScreen111IPC */
    if (g_ipc && g_ipc->latest_tbt.magic == S90_TBT1_MAGIC &&
        (!g_have_tbt || g_ipc->latest_tbt.seq != g_latest_tbt.seq)) {
        if (ihu_validate_s90_tbt1_packet(&g_ipc->latest_tbt)) {
            g_latest_tbt = g_ipc->latest_tbt;
            g_last_tbt_tick = g_api.GetTickCount ? g_api.GetTickCount() : 0u;
            g_have_tbt = 1;
        }
    }
}

static int ihu_get_fresh_active_tbt(S90Tbt1Packet *out_pkt) {
    uint32_t now_ms;
    if (!g_have_tbt || g_latest_tbt.route_state != 1u) {
        return 0;
    }
    now_ms = g_api.GetTickCount ? g_api.GetTickCount() : 0u;
    if ((now_ms - g_last_tbt_tick) > S90_TBT1_STALE_TIMEOUT_MS) {
        return 0;
    }
    if (out_pkt) {
        memcpy(out_pkt, &g_latest_tbt, sizeof(S90Tbt1Packet));
    }
    return 1;
}

static uint32_t ihu_blend_bgra_a256(
    uint32_t dst_bgra,
    uint32_t fg_r,
    uint32_t fg_g,
    uint32_t fg_b,
    uint32_t alpha256
) {
    uint32_t inv = 256u - alpha256;
    uint32_t db = dst_bgra & 0xFFu;
    uint32_t dg = (dst_bgra >> 8) & 0xFFu;
    uint32_t dr = (dst_bgra >> 16) & 0xFFu;
    uint32_t ob = (db * inv + fg_b * alpha256) >> 8;
    uint32_t og = (dg * inv + fg_g * alpha256) >> 8;
    uint32_t or_ = (dr * inv + fg_r * alpha256) >> 8;
    return 0xFF000000u | (or_ << 16) | (og << 8) | ob;
}

static void ihu_put_du1_px(
    uint8_t *du1_va,
    uint32_t stride_bytes,
    uint32_t x,
    uint32_t y,
    uint32_t r,
    uint32_t g,
    uint32_t b,
    uint32_t alpha256
) {
    uint32_t *row;
    if (x >= DIM_DU1_WIDTH || y >= DIM_DU1_HEIGHT) return;
    row = (uint32_t *)(void *)(du1_va + y * stride_bytes);
    if (alpha256 >= 256u) {
        row[x] = 0xFF000000u | (r << 16) | (g << 8) | b;
    } else {
        row[x] = ihu_blend_bgra_a256(row[x], r, g, b, alpha256);
    }
}

static void ihu_fill_du1_rect_blend(
    uint8_t *du1_va,
    uint32_t stride_bytes,
    uint32_t x0,
    uint32_t y0,
    uint32_t w,
    uint32_t h,
    uint32_t r,
    uint32_t g,
    uint32_t b,
    uint32_t alpha256
) {
    uint32_t yy, xx;
    for (yy = 0u; yy < h; ++yy) {
        uint32_t py = y0 + yy;
        if (py >= DIM_DU1_HEIGHT) break;
        for (xx = 0u; xx < w; ++xx) {
            uint32_t px = x0 + xx;
            if (px >= DIM_DU1_WIDTH) break;
            ihu_put_du1_px(du1_va, stride_bytes, px, py, r, g, b, alpha256);
        }
    }
}

/* 5x7 crisp bitmap glyphs for `0-9`, `.`, `k`, `m` (MSB = left column bit 4..0) */
static const uint8_t *ihu_glyph_5x7(char c) {
    static const uint8_t kGlyphs[14][7] = {
        { 0x0Eu, 0x11u, 0x13u, 0x15u, 0x19u, 0x11u, 0x0Eu }, /* '0' */
        { 0x04u, 0x0Cu, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu }, /* '1' */
        { 0x0Eu, 0x11u, 0x01u, 0x06u, 0x08u, 0x10u, 0x1Fu }, /* '2' */
        { 0x1Fu, 0x02u, 0x04u, 0x06u, 0x01u, 0x11u, 0x0Eu }, /* '3' */
        { 0x02u, 0x06u, 0x0Au, 0x12u, 0x1Fu, 0x02u, 0x02u }, /* '4' */
        { 0x1Fu, 0x10u, 0x1Eu, 0x01u, 0x01u, 0x11u, 0x0Eu }, /* '5' */
        { 0x06u, 0x08u, 0x10u, 0x1Eu, 0x11u, 0x11u, 0x0Eu }, /* '6' */
        { 0x1Fu, 0x01u, 0x02u, 0x04u, 0x08u, 0x08u, 0x08u }, /* '7' */
        { 0x0Eu, 0x11u, 0x11u, 0x0Eu, 0x11u, 0x11u, 0x0Eu }, /* '8' */
        { 0x0Eu, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x02u, 0x0Cu }, /* '9' */
        { 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Cu, 0x0Cu }, /* '.' */
        { 0x10u, 0x10u, 0x12u, 0x14u, 0x18u, 0x14u, 0x12u }, /* 'k' */
        { 0x00u, 0x00u, 0x1Au, 0x15u, 0x15u, 0x15u, 0x15u }, /* 'm' */
        { 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u }  /* ' ' */
    };
    if (c >= '0' && c <= '9') return kGlyphs[(uint32_t)(c - '0')];
    if (c == '.') return kGlyphs[10];
    if (c == 'k' || c == 'K') return kGlyphs[11];
    if (c == 'm' || c == 'M') return kGlyphs[12];
    return kGlyphs[13];
}

static void ihu_draw_text_5x7_2x(
    uint8_t *du1_va,
    uint32_t stride_bytes,
    uint32_t x0,
    uint32_t y0,
    const char *txt,
    uint32_t r,
    uint32_t g,
    uint32_t b
) {
    uint32_t cur_x = x0;
    while (txt && *txt) {
        const uint8_t *gl = ihu_glyph_5x7(*txt);
        uint32_t gr, gc;
        uint32_t adv = (*txt == '.') ? 8u : 12u;
        for (gr = 0u; gr < 7u; ++gr) {
            uint8_t bits = gl[gr];
            for (gc = 0u; gc < 5u; ++gc) {
                if ((bits & (1u << (4u - gc))) != 0u) {
                    ihu_fill_du1_rect_blend(
                        du1_va, stride_bytes, cur_x + gc * 2u, y0 + gr * 2u, 2u, 2u, r, g, b, 256u
                    );
                }
            }
        }
        cur_x += adv;
        txt++;
    }
}

static void ihu_format_tbt_distance_ascii(uint32_t dist_m, char out_buf[20]) {
    char *p = out_buf;
    char *end = out_buf + 19;
    out_buf[0] = '\0';
    if (dist_m >= 10000u) {
        uint32_t km = ihu_udivmod32(dist_m + 500u, 1000u, NULL);
        p = ihu_append_u32(p, end, km);
        p = ihu_append_str(p, end, "km");
    } else if (dist_m >= 1000u) {
        uint32_t rem_m = 0u;
        uint32_t km = ihu_udivmod32(dist_m, 1000u, &rem_m);
        uint32_t tenths = ihu_udivmod32(rem_m, 100u, NULL);
        p = ihu_append_u32(p, end, km);
        p = ihu_append_str(p, end, ".");
        p = ihu_append_u32(p, end, tenths);
        p = ihu_append_str(p, end, "km");
    } else {
        p = ihu_append_u32(p, end, dist_m);
        p = ihu_append_str(p, end, "m");
    }
}

static void ihu_draw_maneuver_arrow_20x20(
    uint8_t *du1_va,
    uint32_t stride_bytes,
    uint32_t ox,
    uint32_t oy,
    uint8_t maneuver_type,
    uint32_t r,
    uint32_t g,
    uint32_t b
) {
    uint32_t i;
    if (maneuver_type == 2u) {
        /* Left 90° turn */
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 11u, oy + 7u, 3u, 11u, r, g, b, 256u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 4u,  oy + 7u, 10u, 3u, r, g, b, 256u);
        for (i = 0u; i < 5u; ++i) {
            ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 3u + i, oy + 8u - i, 2u, (i * 2u) + 2u, r, g, b, 256u);
        }
    } else if (maneuver_type == 3u) {
        /* Right 90° turn */
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 6u, oy + 7u, 3u, 11u, r, g, b, 256u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 6u, oy + 7u, 10u, 3u, r, g, b, 256u);
        for (i = 0u; i < 5u; ++i) {
            ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 15u - i, oy + 8u - i, 2u, (i * 2u) + 2u, r, g, b, 256u);
        }
    } else if (maneuver_type == 4u) {
        /* Slight Left / Keep Left ramp */
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 11u, oy + 11u, 3u, 7u, r, g, b, 256u);
        for (i = 0u; i < 7u; ++i) {
            ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 11u - i, oy + 11u - i, 3u, 3u, r, g, b, 256u);
        }
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 4u, oy + 3u, 6u, 2u, r, g, b, 256u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 4u, oy + 3u, 2u, 6u, r, g, b, 256u);
    } else if (maneuver_type == 5u) {
        /* Slight Right / Exit Ramp */
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 6u, oy + 11u, 3u, 7u, r, g, b, 256u);
        for (i = 0u; i < 7u; ++i) {
            ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 6u + i, oy + 11u - i, 3u, 3u, r, g, b, 256u);
        }
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 10u, oy + 3u, 6u, 2u, r, g, b, 256u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 14u, oy + 3u, 2u, 6u, r, g, b, 256u);
    } else if (maneuver_type == 6u) {
        /* U-Turn */
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 12u, oy + 5u, 3u, 13u, r, g, b, 256u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 5u,  oy + 3u, 10u, 3u, r, g, b, 256u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 5u,  oy + 5u, 3u,  9u, r, g, b, 256u);
        for (i = 0u; i < 4u; ++i) {
            ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 3u + i, oy + 12u + i, (7u - i * 2u), 2u, r, g, b, 256u);
        }
    } else {
        /* Straight / Default Up Arrow */
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 8u, oy + 6u, 4u, 12u, r, g, b, 256u);
        for (i = 0u; i < 5u; ++i) {
            ihu_fill_du1_rect_blend(du1_va, stride_bytes, ox + 9u - i, oy + 2u + i, (i * 2u) + 2u, 2u, r, g, b, 256u);
        }
    }
}

static void ihu_draw_lane_capsule_18x22(
    uint8_t *du1_va,
    uint32_t stride_bytes,
    uint32_t lx,
    uint32_t ly,
    uint8_t lane_status,
    uint8_t arrow_mask
) {
    uint32_t fg_r, fg_g, fg_b;
    uint32_t i;
    if (lane_status >= 1u) {
        /* Recommended / Preferred lane: glowing tactical emerald capsule */
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx, ly, 18u, 22u, 16u, 148u, 110u, 212u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx, ly, 18u, 1u,  56u, 232u, 176u, 240u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx, ly + 21u, 18u, 1u, 56u, 232u, 176u, 240u);
        fg_r = 246u;
        fg_g = 254u;
        fg_b = 250u;
    } else {
        /* Non-recommended lane: subtle frosted slate capsule */
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx, ly, 18u, 22u, 26u, 38u, 56u, 156u);
        fg_r = 122u;
        fg_g = 138u;
        fg_b = 160u;
    }

    /* Vertical stem shared by lane arrows */
    ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx + 8u, ly + 8u, 2u, 10u, fg_r, fg_g, fg_b, 256u);

    if ((arrow_mask & S90_LANE_ARROW_STRAIGHT) != 0u || arrow_mask == 0u) {
        for (i = 0u; i < 4u; ++i) {
            ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx + 8u - i, ly + 3u + i, (i * 2u) + 2u, 2u, fg_r, fg_g, fg_b, 256u);
        }
    }
    if ((arrow_mask & (S90_LANE_ARROW_LEFT | S90_LANE_ARROW_SLIGHT_LEFT)) != 0u) {
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx + 3u, ly + 8u, 6u, 2u, fg_r, fg_g, fg_b, 256u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx + 3u, ly + 6u, 2u, 6u, fg_r, fg_g, fg_b, 256u);
    }
    if ((arrow_mask & (S90_LANE_ARROW_RIGHT | S90_LANE_ARROW_SLIGHT_RIGHT)) != 0u) {
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx + 9u, ly + 8u, 6u, 2u, fg_r, fg_g, fg_b, 256u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx + 13u, ly + 6u, 2u, 6u, fg_r, fg_g, fg_b, 256u);
    }
    if ((arrow_mask & S90_LANE_ARROW_UTURN) != 0u) {
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx + 4u, ly + 4u, 6u, 2u, fg_r, fg_g, fg_b, 256u);
        ihu_fill_du1_rect_blend(du1_va, stride_bytes, lx + 4u, ly + 6u, 2u, 7u, fg_r, fg_g, fg_b, 256u);
    }
}

/* Blend BMW iDrive 8.5-style 75%-translucent Micro-HUD top ribbon (`448x38 @ (96, 44)`) onto `DU1` `BGRA8888` */
static void ihu_blend_micro_hud_ribbon_bgra32(
    uint8_t *dst_du1_va,
    uint32_t dst_stride_bytes,
    const S90Tbt1Packet *tbt
) {
    uint32_t rx = DIM_MICRO_HUD_X;
    uint32_t ry = DIM_MICRO_HUD_Y;
    uint32_t rw = DIM_MICRO_HUD_WIDTH;
    uint32_t rh = DIM_MICRO_HUD_HEIGHT;
    uint32_t yy, xx;
    char dist_ascii[20];
    uint32_t arrow_r = 242u, arrow_g = 248u, arrow_b = 255u;
    uint32_t bar_max_w = rw - 16u;
    uint32_t bar_fill_w = bar_max_w;
    uint32_t bar_r = 56u, bar_g = 189u, bar_b = 248u;

    if (!dst_du1_va || !tbt || tbt->route_state != 1u) {
        return;
    }

    /* 1. Rounded 75%-translucent dark glass background (`alpha = 192 / 256`) + subtle top highlight */
    for (yy = 0u; yy < rh; ++yy) {
        uint32_t inset = 0u;
        if (yy == 0u || yy == rh - 1u) inset = 3u;
        else if (yy == 1u || yy == rh - 2u) inset = 1u;
        for (xx = inset; xx + inset < rw; ++xx) {
            if (yy == 0u) {
                ihu_put_du1_px(dst_du1_va, dst_stride_bytes, rx + xx, ry + yy, 84u, 142u, 204u, 168u);
            } else {
                ihu_put_du1_px(dst_du1_va, dst_stride_bytes, rx + xx, ry + yy, 11u, 19u, 32u, 192u);
            }
        }
    }

    /* 2. Left Turn Maneuver Icon + Distance Readout */
    if ((tbt->maneuver_dist_m > 0u && tbt->maneuver_dist_m <= 150u) || tbt->maneuver_state >= 2u) {
        arrow_r = 48u;
        arrow_g = 232u;
        arrow_b = 162u;
    }
    ihu_draw_maneuver_arrow_20x20(
        dst_du1_va, dst_stride_bytes, rx + 10u, ry + 7u, tbt->maneuver_type, arrow_r, arrow_g, arrow_b
    );

    ihu_format_tbt_distance_ascii(tbt->maneuver_dist_m, dist_ascii);
    ihu_draw_text_5x7_2x(dst_du1_va, dst_stride_bytes, rx + 38u, ry + 11u, dist_ascii, 246u, 250u, 255u);

    /* 3. Right Multi-Lane Guidance Strip (`0x5204` per-lane recommended emerald highlight pills) */
    if (tbt->lanes_showing != 0u && tbt->lane_count > 0u) {
        uint32_t n_lanes = tbt->lane_count;
        uint32_t strip_w;
        uint32_t lx0;
        uint32_t li;
        if (n_lanes > S90_TBT1_MAX_LANES) n_lanes = S90_TBT1_MAX_LANES;
        strip_w = n_lanes * 21u - 3u;
        lx0 = (rx + rw - 10u) - strip_w;
        for (li = 0u; li < n_lanes; ++li) {
            ihu_draw_lane_capsule_18x22(
                dst_du1_va,
                dst_stride_bytes,
                lx0 + li * 21u,
                ry + 6u,
                tbt->lane_status[li],
                tbt->lane_arrows[li]
            );
        }
    }

    /* 4. Bottom 3px Dynamic Distance Countdown Progress Bar (`ry + 33..35`) */
    ihu_fill_du1_rect_blend(dst_du1_va, dst_stride_bytes, rx + 8u, ry + 33u, bar_max_w, 3u, 36u, 52u, 76u, 180u);
    if (tbt->step_initial_dist_m > 0u) {
        uint32_t rem_c = (tbt->maneuver_dist_m < tbt->step_initial_dist_m)
                             ? tbt->maneuver_dist_m
                             : tbt->step_initial_dist_m;
        bar_fill_w = ihu_udivmod32(rem_c * bar_max_w, tbt->step_initial_dist_m, NULL);
        if (bar_fill_w < 6u && tbt->maneuver_dist_m > 0u) bar_fill_w = 6u;
    }
    if (tbt->maneuver_dist_m > 0u && tbt->maneuver_dist_m <= 80u) {
        bar_r = 251u;
        bar_g = 191u;
        bar_b = 36u;
    } else if (tbt->maneuver_dist_m > 0u && tbt->maneuver_dist_m <= 280u) {
        bar_r = 52u;
        bar_g = 211u;
        bar_b = 153u;
    }
    if (bar_fill_w > 0u) {
        ihu_fill_du1_rect_blend(
            dst_du1_va, dst_stride_bytes, rx + 8u, ry + 33u, bar_fill_w, 3u, bar_r, bar_g, bar_b, 240u
        );
    }
}

/* -------------------------------------------------------------------------
 * Gate 4A: Contiguous Physical DDR Validation (`[0x40000000, 0xC0000000)`),
 *          `GraphicsLib` + `PhysicalMemory.dll` Double-Buffer & `DTD1:` Lease
 * ------------------------------------------------------------------------- */

static int ihu_is_valid_rcar_phys(uint32_t phys_addr, uint32_t byte_len) {
    if ((phys_addr & 15u) != 0u || byte_len == 0u) {
        return 0;
    }
    if (phys_addr < IHU32_PHYS_RAM_START || phys_addr >= IHU32_PHYS_RAM_END) {
        return 0;
    }
    return byte_len <= (IHU32_PHYS_RAM_END - phys_addr) ? 1 : 0;
}

typedef struct {
    HANDLE   hPhysMemLib;
    void    *ngfx_pixmap;
    uint8_t *mapped_base_va;
    uint32_t mapped_total_bytes;
    uint32_t phys[2];
    uint8_t *va[2];
    uint32_t front_idx;
    int      ready;
} S90Du1SurfaceState;

static S90Du1SurfaceState g_du1;

static uint8_t *ihu_map_physical_ddr(uint32_t phys_addr, uint32_t byte_len) {
    uint32_t req[2];
    uint32_t out_va = 0u;
    DWORD ret_bytes = 0u;

    if (!ihu_is_valid_rcar_phys(phys_addr, byte_len)) return NULL;
    if (!g_du1.hPhysMemLib) {
        if (!g_api.LoadKernelLibrary || !g_api.KernelLibIoControl) return NULL;
        g_du1.hPhysMemLib = g_api.LoadKernelLibrary(L"PhysicalMemory.dll");
        if (!g_du1.hPhysMemLib || g_du1.hPhysMemLib == INVALID_HANDLE_VALUE) {
            g_du1.hPhysMemLib = NULL;
            return NULL;
        }
    }
    req[0] = phys_addr;
    req[1] = byte_len;
    if (!g_api.KernelLibIoControl(g_du1.hPhysMemLib, 1u, req, sizeof(req), &out_va, sizeof(out_va), &ret_bytes) ||
        out_va == 0u) {
        return NULL;
    }
    return (uint8_t *)(uintptr_t)out_va;
}

static void ihu_unmap_physical_ddr(uint8_t *va) {
    uint32_t req[2];
    DWORD ret_bytes = 0u;
    if (!va || !g_du1.hPhysMemLib || !g_api.KernelLibIoControl) return;
    req[0] = (uint32_t)(uintptr_t)va;
    req[1] = 0u;
    g_api.KernelLibIoControl(g_du1.hPhysMemLib, 2u, req, sizeof(req), NULL, 0u, &ret_bytes);
}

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
    if (!ihu_is_valid_rcar_phys(p2dsa0r, DIM_DU1_BUFFER_SPAN) ||
        !ihu_is_valid_rcar_phys(p2dsa1r, DIM_DU1_BUFFER_SPAN)) {
        ihu_log_line("plane", "REJECTED non-DDR physical address on DTD1 0x1B6/0x1B7");
        return 0;
    }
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
            ihu_is_valid_rcar_phys(rec.orig_p2dsa0r, DIM_DU1_BUFFER_SPAN) &&
            ihu_is_valid_rcar_phys(rec.orig_p2dsa1r, DIM_DU1_BUFFER_SPAN)) {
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

    if (!ihu_is_valid_rcar_phys(target_phys0, DIM_DU1_BUFFER_SPAN) ||
        !ihu_is_valid_rcar_phys(target_phys1, DIM_DU1_BUFFER_SPAN)) {
        return 0;
    }
    if (g_plane_leased) {
        return ihu_dtd1_write_pair_atomic(g_dtd1_handle, target_phys0, target_phys1);
    }
    if (!ihu_open_and_verify_dtd1()) return 0;

    /* Respect Two-Gate DIM Map Architecture: only flip DU1 Plane 2 when (0x27D & 0xF0) == 0x20 */
    if (!ihu_dtd1_read_reg(g_dtd1_handle, DTD1_REG_LAYER_ORDER, &order_reg) ||
        (order_reg & DTD1_ORDER_DIM_MAP_ACTIVE_MASK) != DTD1_ORDER_DIM_MAP_ACTIVE_VAL) {
        return 0;
    }
    if (!ihu_dtd1_read_reg(g_dtd1_handle, DTD1_REG_P2DSA0R, &stock_0) ||
        !ihu_dtd1_read_reg(g_dtd1_handle, DTD1_REG_P2DSA1R, &stock_1) ||
        !ihu_is_valid_rcar_phys(stock_0, DIM_DU1_BUFFER_SPAN) ||
        !ihu_is_valid_rcar_phys(stock_1, DIM_DU1_BUFFER_SPAN)) {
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
    ihu_log_line("plane", "acquired DU1 640x480 plane lease after rendering initial IDR frame");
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
        if (g_api.Sleep) g_api.Sleep(40u);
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

static int ihu_init_du1_offscreen_surfaces(void) {
    uint32_t pix_about[8];
    uint32_t total_bytes = DIM_DU1_BUFFER_SPAN * 2u; /* 2 * 640 * 480 * 4 = 2,457,600 B */
    uint32_t phys_base = 0u;

    if (g_du1.ready) return 1;
    memset(pix_about, 0, sizeof(pix_about));

    if (!g_api.hGraphicsLib) {
        g_api.hGraphicsLib = __imp_LoadLibraryW(L"GraphicsLib.dll");
        if (g_api.hGraphicsLib) {
            g_api.NGFX_GetSurfaceInfo = (PFN_NGFX_GetSurfaceInfo)(uintptr_t)__imp_GetProcAddressA(
                g_api.hGraphicsLib, "NGFX_GetSurfaceInfo"
            );
            g_api.NGFX_CreatePixmapSurface = (PFN_NGFX_CreatePixmapSurface)(uintptr_t)__imp_GetProcAddressA(
                g_api.hGraphicsLib, "NGFX_CreatePixmapSurface"
            );
            g_api.NGFX_DeletePixmapSurface = (PFN_NGFX_DeletePixmapSurface)(uintptr_t)__imp_GetProcAddressA(
                g_api.hGraphicsLib, "NGFX_DeletePixmapSurface"
            );
            g_api.NSurface_GetPhysAddr = (PFN_NSurface_GetPhysAddr)(uintptr_t)__imp_GetProcAddressA(
                g_api.hGraphicsLib, "?GetCurrent3DRenderAddress@NSurface@@QAAKXZ"
            );
        }
    }

    /* Primary safe path: allocate dedicated off-screen contiguous DDR pixmap (640 x 960 x 4 B) */
    if (g_api.NGFX_CreatePixmapSurface && g_api.NGFX_DeletePixmapSurface && g_api.NSurface_GetPhysAddr) {
        void *pix = g_api.NGFX_CreatePixmapSurface((int)DIM_DU1_WIDTH, (int)(DIM_DU1_HEIGHT * 2u), pix_about);
        if (pix) {
            phys_base = g_api.NSurface_GetPhysAddr(pix);
            if (ihu_is_valid_rcar_phys(phys_base, total_bytes) && (phys_base & 0xFFFu) == 0u) {
                uint8_t *va = ihu_map_physical_ddr(phys_base, total_bytes);
                if (va) {
                    memset(va, 0, total_bytes);
                    g_du1.ngfx_pixmap = pix;
                    g_du1.mapped_base_va = va;
                    g_du1.mapped_total_bytes = total_bytes;
                    g_du1.phys[0] = phys_base;
                    g_du1.phys[1] = phys_base + DIM_DU1_BUFFER_SPAN;
                    g_du1.va[0]   = va;
                    g_du1.va[1]   = va + DIM_DU1_BUFFER_SPAN;
                    g_du1.front_idx = 0u;
                    g_du1.ready = 1;
                    ihu_log_line("du1", "allocated dedicated off-screen GraphicsLib DDR double-buffer");
                    return 1;
                }
            }
            g_api.NGFX_DeletePixmapSurface(pix);
        }
    }

    /* Secondary fallback: query stock Primary Surface 1 DDR pages if valid in [0x40000000, 0xC0000000) */
    if (g_api.NGFX_GetSurfaceInfo) {
        uint32_t surf_info[6];
        memset(surf_info, 0, sizeof(surf_info));
        g_api.NGFX_GetSurfaceInfo(NGFX_KIND_PRIMARY_SURFACE, NGFX_IDX_DIM_DU1, surf_info);
        if (surf_info[0] == DIM_DU1_WIDTH && surf_info[1] == DIM_DU1_HEIGHT &&
            ihu_is_valid_rcar_phys(surf_info[3], DIM_DU1_BUFFER_SPAN)) {
            uint32_t p0 = surf_info[3];
            uint32_t p1 = ihu_is_valid_rcar_phys(surf_info[4], DIM_DU1_BUFFER_SPAN)
                              ? surf_info[4]
                              : (p0 + DIM_DU1_BUFFER_SPAN);
            if (ihu_is_valid_rcar_phys(p1, DIM_DU1_BUFFER_SPAN)) {
                uint8_t *v0 = ihu_map_physical_ddr(p0, DIM_DU1_BUFFER_SPAN);
                uint8_t *v1 = (p1 == p0) ? v0 : ihu_map_physical_ddr(p1, DIM_DU1_BUFFER_SPAN);
                if (v0 && v1) {
                    g_du1.phys[0] = p0;
                    g_du1.phys[1] = p1;
                    g_du1.va[0]   = v0;
                    g_du1.va[1]   = v1;
                    g_du1.front_idx = 0u;
                    g_du1.ready = 1;
                    return 1;
                }
                if (v0) ihu_unmap_physical_ddr(v0);
                if (v1 && v1 != v0) ihu_unmap_physical_ddr(v1);
            }
        }
    }
    return 0;
}

static void ihu_shutdown_du1_offscreen_surfaces(void) {
    ihu_release_du1_plane_lease();
    if (g_du1.mapped_base_va) {
        memset(g_du1.mapped_base_va, 0, g_du1.mapped_total_bytes);
        ihu_unmap_physical_ddr(g_du1.mapped_base_va);
        g_du1.mapped_base_va = NULL;
    } else {
        if (g_du1.va[0]) ihu_unmap_physical_ddr(g_du1.va[0]);
        if (g_du1.va[1] && g_du1.va[1] != g_du1.va[0]) ihu_unmap_physical_ddr(g_du1.va[1]);
    }
    if (g_du1.ngfx_pixmap && g_api.NGFX_DeletePixmapSurface) {
        g_api.NGFX_DeletePixmapSurface(g_du1.ngfx_pixmap);
        g_du1.ngfx_pixmap = NULL;
    }
    g_du1.va[0] = NULL;
    g_du1.va[1] = NULL;
    g_du1.ready = 0;
}

/* -------------------------------------------------------------------------
 * Complete R-Car H2 `OMX.RENESAS.VIDEO.DECODER.H264` Hardware Decoder Engine
 * ------------------------------------------------------------------------- */

#define S90_OMX_MAX_BUFS    16u
#define S90_OMX_OUT_QUEUE   32u

typedef struct {
    OmxComponent          *comp;
    WINCE_CRITICAL_SECTION lock;
    int                    lock_inited;
    int                    omx_inited;
    int                    running;
    volatile int           accepting_out;
    volatile uint32_t      cur_state;
    volatile uint32_t      hw_errors;
    HANDLE                 state_evt;
    HANDLE                 in_evt;
    HANDLE                 out_evt;
    uint32_t               first_port;
    uint32_t               in_buf_count;
    uint32_t               out_buf_count;
    uint32_t               crop_w;
    uint32_t               crop_h;
    uint32_t               out_stride;
    uint32_t               out_slice_h;
    OmxBufferHeader       *in_all[S90_OMX_MAX_BUFS];
    OmxBufferHeader       *out_all[S90_OMX_MAX_BUFS];
    OmxBufferHeader       *in_free[S90_OMX_MAX_BUFS];
    OmxBufferHeader       *out_ready[S90_OMX_OUT_QUEUE];
    volatile uint32_t      in_put;
    volatile uint32_t      in_got;
    volatile uint32_t      out_put;
    volatile uint32_t      out_got;
} S90OmxDecoderState;

static S90OmxDecoderState g_omx;

static int32_t ihu_omx_on_event(
    OmxComponent *comp,
    void *app_data,
    uint32_t event,
    uint32_t data1,
    uint32_t data2,
    void *event_data
) {
    (void)comp;
    (void)app_data;
    (void)event_data;
    if (event == 0u && data1 == OMX_CMD_STATE_SET) {
        g_omx.cur_state = data2;
        if (g_omx.state_evt && g_api.EventModify) {
            g_api.EventModify(g_omx.state_evt, WINCE_EVENT_SET);
        }
    } else if (event == 1u && data1 != 0x80001005u) {
        g_omx.hw_errors += 1u;
    }
    return 0;
}

static int32_t ihu_omx_on_empty_done(OmxComponent *comp, void *app_data, OmxBufferHeader *buf) {
    (void)comp;
    (void)app_data;
    if (g_omx.lock_inited && g_api.EnterCriticalSection && g_api.LeaveCriticalSection) {
        g_api.EnterCriticalSection(&g_omx.lock);
        g_omx.in_free[g_omx.in_put & (S90_OMX_MAX_BUFS - 1u)] = buf;
        g_omx.in_put += 1u;
        g_api.LeaveCriticalSection(&g_omx.lock);
    }
    if (g_omx.in_evt && g_api.EventModify) {
        g_api.EventModify(g_omx.in_evt, WINCE_EVENT_SET);
    }
    return 0;
}

static int32_t ihu_omx_on_fill_done(OmxComponent *comp, void *app_data, OmxBufferHeader *buf) {
    (void)comp;
    (void)app_data;
    if (g_omx.lock_inited && g_api.EnterCriticalSection && g_api.LeaveCriticalSection) {
        g_api.EnterCriticalSection(&g_omx.lock);
        g_omx.out_ready[g_omx.out_put & (S90_OMX_OUT_QUEUE - 1u)] = buf;
        g_omx.out_put += 1u;
        g_api.LeaveCriticalSection(&g_omx.lock);
    }
    if (g_omx.out_evt && g_api.EventModify) {
        g_api.EventModify(g_omx.out_evt, WINCE_EVENT_SET);
    }
    return 0;
}

static void *const g_omx_callbacks[3] = {
    (void *)(uintptr_t)ihu_omx_on_event,
    (void *)(uintptr_t)ihu_omx_on_empty_done,
    (void *)(uintptr_t)ihu_omx_on_fill_done
};

static int ihu_omx_wait_state(uint32_t target_state, uint32_t timeout_ms) {
    uint32_t start = g_api.GetTickCount ? g_api.GetTickCount() : 0u;
    while ((g_api.GetTickCount() - start) < timeout_ms) {
        if (g_omx.cur_state == target_state) {
            return 1;
        }
        if (g_omx.state_evt && g_api.WaitForSingleObject) {
            g_api.WaitForSingleObject(g_omx.state_evt, 40u);
        } else {
            g_api.Sleep(20u);
        }
    }
    return (g_omx.cur_state == target_state) ? 1 : 0;
}

static void ihu_omx_close_decoder(void) {
    uint32_t i;
    g_omx.accepting_out = 0;
    if (g_omx.comp) {
        if (g_omx.cur_state == OMX_STATE_EXECUTING) {
            if (g_omx.state_evt && g_api.EventModify) g_api.EventModify(g_omx.state_evt, WINCE_EVENT_RESET);
            if (g_omx.comp->SendCommand(g_omx.comp, OMX_CMD_STATE_SET, OMX_STATE_IDLE, NULL) == 0) {
                ihu_omx_wait_state(OMX_STATE_IDLE, 1500u);
            }
        }
        if (g_omx.cur_state == OMX_STATE_IDLE) {
            if (g_omx.state_evt && g_api.EventModify) g_api.EventModify(g_omx.state_evt, WINCE_EVENT_RESET);
            (void)g_omx.comp->SendCommand(g_omx.comp, OMX_CMD_STATE_SET, OMX_STATE_LOADED, NULL);
            for (i = 0u; i < S90_OMX_MAX_BUFS; ++i) {
                if (g_omx.in_all[i]) {
                    (void)g_omx.comp->FreeBuffer(g_omx.comp, g_omx.first_port, g_omx.in_all[i]);
                    g_omx.in_all[i] = NULL;
                }
                if (g_omx.out_all[i]) {
                    (void)g_omx.comp->FreeBuffer(g_omx.comp, g_omx.first_port + 1u, g_omx.out_all[i]);
                    g_omx.out_all[i] = NULL;
                }
            }
            ihu_omx_wait_state(OMX_STATE_LOADED, 1500u);
        }
        if (g_api.OMX_FreeHandle) {
            (void)g_api.OMX_FreeHandle(g_omx.comp);
        }
        g_omx.comp = NULL;
    }
    if (g_omx.omx_inited && g_api.OMX_Deinit) {
        g_api.OMX_Deinit();
        g_omx.omx_inited = 0;
    }
    g_omx.running = 0;
}

static int ihu_omx_open_decoder(uint32_t crop_w, uint32_t crop_h) {
    uint32_t init_param[4];
    uint32_t port_def[2][24];
    uint32_t fmt_param[7];
    uint32_t unit_param[4];
    uint32_t reorder_param[4];
    uint32_t aligned_w = (crop_w + 15u) & ~15u;
    uint32_t aligned_h = (crop_h + 15u) & ~15u;
    uint32_t k, i;

    if (!g_api.hOmxCore) {
        g_api.hOmxCore = __imp_LoadLibraryW(OMXR_CORE_DLL_PATH_W);
        if (g_api.hOmxCore) {
            g_api.OMX_Init        = (PFN_OMX_Init)(uintptr_t)__imp_GetProcAddressA(g_api.hOmxCore, "OMX_Init");
            g_api.OMX_Deinit      = (PFN_OMX_Deinit)(uintptr_t)__imp_GetProcAddressA(g_api.hOmxCore, "OMX_Deinit");
            g_api.OMX_GetHandle   = (PFN_OMX_GetHandle)(uintptr_t)__imp_GetProcAddressA(g_api.hOmxCore, "OMX_GetHandle");
            g_api.OMX_FreeHandle  = (PFN_OMX_FreeHandle)(uintptr_t)__imp_GetProcAddressA(g_api.hOmxCore, "OMX_FreeHandle");
            g_api.OMXR_SetLogMode = (PFN_OMXR_SetLogMode)(uintptr_t)__imp_GetProcAddressA(g_api.hOmxCore, "OMXR_SetLogMode");
        }
    }
    if (!g_api.OMX_Init || !g_api.OMX_GetHandle || !g_api.OMX_FreeHandle) {
        return 0;
    }

    if (!g_omx.lock_inited && g_api.InitializeCriticalSection) {
        g_api.InitializeCriticalSection(&g_omx.lock);
        g_omx.lock_inited = 1;
    }
    if (!g_omx.state_evt && g_api.CreateEventW) {
        g_omx.state_evt = g_api.CreateEventW(NULL, 0, 0, NULL);
        g_omx.in_evt    = g_api.CreateEventW(NULL, 0, 0, NULL);
        g_omx.out_evt   = g_api.CreateEventW(NULL, 0, 0, NULL);
    }

    if (g_omx.running) {
        if (g_omx.crop_w == crop_w && g_omx.crop_h == crop_h) {
            return 1;
        }
        ihu_omx_close_decoder();
    }

    if (g_api.OMXR_SetLogMode) {
        g_api.OMXR_SetLogMode(0u);
    }
    if (g_api.OMX_Init() != 0) {
        return 0;
    }
    g_omx.omx_inited = 1;
    g_omx.cur_state  = OMX_STATE_LOADED;
    g_omx.hw_errors  = 0u;
    g_omx.in_put     = 0u;
    g_omx.in_got     = 0u;
    g_omx.out_put    = 0u;
    g_omx.out_got    = 0u;

    if (g_api.OMX_GetHandle(&g_omx.comp, OMXR_H264_DECODER_COMPONENT_NAME, NULL, (void *)g_omx_callbacks) != 0 ||
        !g_omx.comp) {
        ihu_omx_close_decoder();
        return 0;
    }

    memset(init_param, 0, sizeof(init_param));
    init_param[0] = 16u;
    if (g_omx.comp->GetParameter(g_omx.comp, OMX_INDEX_PARAM_VIDEO_INIT, init_param) != 0) {
        ihu_omx_close_decoder();
        return 0;
    }
    g_omx.first_port = init_param[3];

    for (k = 0u; k < 2u; ++k) {
        uint32_t *p = port_def[k];
        memset(p, 0, sizeof(port_def[k]));
        p[0] = 0x60u;
        p[2] = g_omx.first_port + k;
        if (g_omx.comp->GetParameter(g_omx.comp, OMX_INDEX_PARAM_PORT_DEFINITION, p) != 0) {
            ihu_omx_close_decoder();
            return 0;
        }
        p[12] = aligned_w;
        p[13] = aligned_h;
        if (k == 1u) {
            p[14] = (aligned_w + 31u) & ~31u;
            p[15] = (aligned_h + 31u) & ~31u;
            p[20] = OMX_COLOR_FORMAT_YUV420_SEMIPLANAR; /* 0x15 = NV12 */
        }
        if (g_omx.comp->SetParameter(g_omx.comp, OMX_INDEX_PARAM_PORT_DEFINITION, p) != 0) {
            ihu_omx_close_decoder();
            return 0;
        }
    }

    memset(fmt_param, 0, sizeof(fmt_param));
    fmt_param[0] = 0x1Cu;
    fmt_param[2] = g_omx.first_port + 1u;
    fmt_param[5] = OMX_COLOR_FORMAT_YUV420_SEMIPLANAR;
    (void)g_omx.comp->SetParameter(g_omx.comp, OMX_INDEX_PARAM_VIDEO_PORT_FORMAT, fmt_param);

    /* Whole access-unit input mode (0x7F005000, StoreUnit = 0) on input port */
    memset(unit_param, 0, sizeof(unit_param));
    unit_param[0] = 16u;
    unit_param[2] = g_omx.first_port;
    if (g_omx.comp->GetParameter(g_omx.comp, OMXR_MC_INDEX_PARAM_STREAM_UNIT, unit_param) == 0) {
        unit_param[3] = 0u;
        (void)g_omx.comp->SetParameter(g_omx.comp, OMXR_MC_INDEX_PARAM_STREAM_UNIT, unit_param);
    }

    /* Zero-latency display-order output without B-frame holdback (0x7F004000, bReorder = 0) */
    memset(reorder_param, 0, sizeof(reorder_param));
    reorder_param[0] = 16u;
    reorder_param[2] = g_omx.first_port + 1u;
    if (g_omx.comp->GetParameter(g_omx.comp, OMXR_MC_INDEX_PARAM_VIDEO_REORDER, reorder_param) == 0) {
        reorder_param[3] = 0u;
        (void)g_omx.comp->SetParameter(g_omx.comp, OMXR_MC_INDEX_PARAM_VIDEO_REORDER, reorder_param);
    }

    for (k = 0u; k < 2u; ++k) {
        port_def[k][0] = 0x60u;
        port_def[k][2] = g_omx.first_port + k;
        if (g_omx.comp->GetParameter(g_omx.comp, OMX_INDEX_PARAM_PORT_DEFINITION, port_def[k]) != 0) {
            ihu_omx_close_decoder();
            return 0;
        }
    }
    g_omx.in_buf_count  = port_def[0][4];
    g_omx.out_buf_count = port_def[1][4];
    if (g_omx.in_buf_count == 0u || g_omx.in_buf_count > S90_OMX_MAX_BUFS ||
        g_omx.out_buf_count == 0u || g_omx.out_buf_count > S90_OMX_MAX_BUFS) {
        ihu_omx_close_decoder();
        return 0;
    }

    g_omx.crop_w      = crop_w;
    g_omx.crop_h      = crop_h;
    g_omx.out_stride  = port_def[1][14] ? port_def[1][14] : ((aligned_w + 31u) & ~31u);
    g_omx.out_slice_h = port_def[1][15] ? port_def[1][15] : aligned_h;

    if (g_omx.state_evt && g_api.EventModify) g_api.EventModify(g_omx.state_evt, WINCE_EVENT_RESET);
    if (g_omx.comp->SendCommand(g_omx.comp, OMX_CMD_STATE_SET, OMX_STATE_IDLE, NULL) != 0) {
        ihu_omx_close_decoder();
        return 0;
    }

    for (k = 0u; k < 2u; ++k) {
        uint32_t cnt = (k == 0u) ? g_omx.in_buf_count : g_omx.out_buf_count;
        uint32_t bsz = port_def[k][6];
        for (i = 0u; i < cnt; ++i) {
            OmxBufferHeader *bh = NULL;
            if (g_omx.comp->AllocateBuffer(g_omx.comp, &bh, g_omx.first_port + k, NULL, bsz) != 0 || !bh) {
                ihu_omx_close_decoder();
                return 0;
            }
            if (k == 0u) {
                g_omx.in_all[i] = bh;
                g_omx.in_free[g_omx.in_put & (S90_OMX_MAX_BUFS - 1u)] = bh;
                g_omx.in_put += 1u;
            } else {
                g_omx.out_all[i] = bh;
            }
        }
    }
    if (!ihu_omx_wait_state(OMX_STATE_IDLE, 2000u)) {
        ihu_omx_close_decoder();
        return 0;
    }

    if (g_omx.state_evt && g_api.EventModify) g_api.EventModify(g_omx.state_evt, WINCE_EVENT_RESET);
    if (g_omx.comp->SendCommand(g_omx.comp, OMX_CMD_STATE_SET, OMX_STATE_EXECUTING, NULL) != 0 ||
        !ihu_omx_wait_state(OMX_STATE_EXECUTING, 2000u)) {
        ihu_omx_close_decoder();
        return 0;
    }

    g_omx.accepting_out = 1;
    for (i = 0u; i < g_omx.out_buf_count; ++i) {
        if (g_omx.comp->FillThisBuffer(g_omx.comp, g_omx.out_all[i]) != 0) {
            ihu_omx_close_decoder();
            return 0;
        }
    }
    g_omx.running = 1;
    ihu_log_line("omx", "OMX.RENESAS.VIDEO.DECODER.H264 executing (NV12 0x15, bReorder=0)");
    return 1;
}

static OmxBufferHeader *ihu_omx_acquire_input_buf(uint32_t timeout_ms) {
    uint32_t start = g_api.GetTickCount ? g_api.GetTickCount() : 0u;
    while ((g_api.GetTickCount() - start) < timeout_ms) {
        OmxBufferHeader *b = NULL;
        if (g_omx.lock_inited && g_api.EnterCriticalSection && g_api.LeaveCriticalSection) {
            g_api.EnterCriticalSection(&g_omx.lock);
            if (g_omx.in_got != g_omx.in_put) {
                b = g_omx.in_free[g_omx.in_got & (S90_OMX_MAX_BUFS - 1u)];
                g_omx.in_got += 1u;
            }
            g_api.LeaveCriticalSection(&g_omx.lock);
        }
        if (b) return b;
        if (g_omx.in_evt && g_api.WaitForSingleObject) {
            g_api.WaitForSingleObject(g_omx.in_evt, 30u);
        } else {
            g_api.Sleep(10u);
        }
    }
    return NULL;
}

static int ihu_omx_feed_annexb_au(
    const uint8_t *cfg_prefix,
    uint32_t cfg_len,
    const uint8_t *au_data,
    uint32_t au_len
) {
    uint32_t at = 0u;
    uint32_t total = cfg_len + au_len;

    if (!g_omx.running || !g_omx.comp || total == 0u) return 0;

    while (at < total) {
        OmxBufferHeader *b = ihu_omx_acquire_input_buf(500u);
        uint32_t filled = 0u;
        int32_t rc;
        int retry;
        if (!b || !b->pBuffer || b->nAllocLen == 0u) {
            return 0;
        }
        while (filled < b->nAllocLen && at < total) {
            const uint8_t *src = (at < cfg_len) ? (cfg_prefix + at) : (au_data + (at - cfg_len));
            uint32_t avail = (at < cfg_len) ? (cfg_len - at) : (total - at);
            uint32_t room = b->nAllocLen - filled;
            uint32_t chunk = (avail < room) ? avail : room;
            memcpy(b->pBuffer + filled, src, chunk);
            filled += chunk;
            at += chunk;
        }
        b->nOffset = 0u;
        b->nFilledLen = filled;
        b->nTickCount = 0u;
        b->nTimeStampLo = g_api.GetTickCount ? g_api.GetTickCount() : 0u;
        b->nTimeStampHi = 0u;
        b->nFlags = (at == total) ? OMX_BUFFERFLAG_ENDOFFRAME : 0u;

        rc = OMX_ERR_NOT_READY;
        for (retry = 0; retry < 50; ++retry) {
            rc = g_omx.comp->EmptyThisBuffer(g_omx.comp, b);
            if (rc != OMX_ERR_NOT_READY) break;
            g_api.Sleep(4u);
        }
        if (rc != 0) {
            if (g_omx.lock_inited && g_api.EnterCriticalSection && g_api.LeaveCriticalSection) {
                g_api.EnterCriticalSection(&g_omx.lock);
                g_omx.in_free[g_omx.in_put & (S90_OMX_MAX_BUFS - 1u)] = b;
                g_omx.in_put += 1u;
                g_api.LeaveCriticalSection(&g_omx.lock);
            }
            return 0;
        }
    }
    return 1;
}

static void ihu_omx_drain_and_render_du1(void) {
    if (!g_omx.running || !g_omx.comp) return;

    for (;;) {
        OmxBufferHeader *b = NULL;
        int has_newer = 0;

        if (g_omx.lock_inited && g_api.EnterCriticalSection && g_api.LeaveCriticalSection) {
            g_api.EnterCriticalSection(&g_omx.lock);
            if (g_omx.out_got != g_omx.out_put) {
                b = g_omx.out_ready[g_omx.out_got & (S90_OMX_OUT_QUEUE - 1u)];
                g_omx.out_got += 1u;
                has_newer = (g_omx.out_got != g_omx.out_put);
            }
            g_api.LeaveCriticalSection(&g_omx.lock);
        }
        if (!b) break;

        if (!has_newer && g_omx.accepting_out && b->pBuffer && b->nFilledLen > 0u) {
            uint32_t y_plane_bytes = g_omx.out_stride * g_omx.out_slice_h;
            uint32_t min_nv12_bytes = y_plane_bytes + (g_omx.out_stride * (g_omx.crop_h >> 1));
            if (b->nOffset + min_nv12_bytes <= b->nAllocLen) {
                g_idr_wd.vcp3_ready_frames += 1u;
                if (g_ipc) g_ipc->omx_decoded_frames = g_idr_wd.vcp3_ready_frames;

                if (ihu_init_du1_offscreen_surfaces()) {
                    uint32_t back_idx = g_du1.front_idx ^ 1u;
                    const uint8_t *src_y  = b->pBuffer + b->nOffset;
                    const uint8_t *src_uv = src_y + y_plane_bytes;

                    /* Render full 640x480 BGRA8888 frame into off-screen back buffer FIRST */
                    s90_render_nv12_to_du1_bgra(
                        g_du1.va[back_idx],
                        DIM_DU1_ROW_STRIDE,
                        src_y,
                        src_uv,
                        g_omx.out_stride,
                        g_omx.crop_w,
                        g_omx.crop_h
                    );

                    /* Blend real-time S90TBT1 translucent lane/countdown Micro-HUD top ribbon */
                    ihu_poll_tbt_udp_telemetry();
                    {
                        S90Tbt1Packet active_tbt;
                        if (ihu_get_fresh_active_tbt(&active_tbt)) {
                            ihu_blend_micro_hud_ribbon_bgra32(
                                g_du1.va[back_idx],
                                DIM_DU1_ROW_STRIDE,
                                &active_tbt
                            );
                            if (g_ipc) {
                                g_ipc->micro_hud_frames_blended += 1u;
                            }
                        }
                    }

                    /* Flip DTD1 0x1B6/0x1B7 ONLY AFTER back buffer holds rendered pixels! */
                    if (ihu_acquire_du1_plane_lease(g_du1.phys[back_idx], g_du1.phys[back_idx])) {
                        g_du1.front_idx = back_idx;
                        g_idr_wd.du1_drawn_frames += 1u;
                        if (g_ipc) g_ipc->du1_drawn_frames = g_idr_wd.du1_drawn_frames;
                    }
                }
            }
        }

        b->nFilledLen = 0u;
        b->nOffset = 0u;
        b->nFlags = 0u;
        if (g_omx.accepting_out && g_omx.comp) {
            (void)g_omx.comp->FillThisBuffer(g_omx.comp, b);
        }
    }
}

/* Wrap-safe read from `g_ipc->h264_ring` (`S90_ALTSCREEN_RING_CAPACITY` power-of-two) */
static void ihu_ipc_ring_copy_out(uint32_t ring_pos, uint8_t *dst, uint32_t len) {
    uint32_t idx = ring_pos & (S90_ALTSCREEN_RING_CAPACITY - 1u);
    uint32_t first = S90_ALTSCREEN_RING_CAPACITY - idx;
    if (first >= len) {
        memcpy(dst, g_ipc->h264_ring + idx, len);
    } else {
        memcpy(dst, g_ipc->h264_ring + idx, first);
        memcpy(dst + first, g_ipc->h264_ring, len - first);
    }
}

/* -------------------------------------------------------------------------
 * Background `OMX VCP3 -> DU1` Worker Thread (Survives `state=2/6/7`!)
 * ------------------------------------------------------------------------- */

static DWORD ihu_dim_altscreen_worker_thread(LPVOID unused_param) {
    uint32_t dipo_pid = 0u;
    uintptr_t cli_base = 0u;
    HANDLE hDipo = NULL;
    uint8_t *au_scratch = NULL;
    uint8_t annexb_cfg[512];
    uint32_t annexb_cfg_len = 0u;
    uint32_t cfg_pending_len = 0u;
    uint32_t last_avcc_crc = 0u;
    uint32_t stream_w = ALTSCREEN_STREAM_WIDTH;
    uint32_t stream_h = ALTSCREEN_STREAM_HEIGHT;
    int need_idr = 1;

    const volatile S90DimSideloadAbiManifest *abi_check = &g_ihu32_dim_abi_manifest;

    (void)unused_param;
    ihu_touch_stack_pages();
    memset(&g_du1, 0, sizeof(g_du1));
    memset(&g_omx, 0, sizeof(g_omx));
    if (abi_check->dipo_crc32 != DIPO_EXE_EXPECTED_CRC32 ||
        abi_check->rva_request_ui != DIPOCLIENT_RVA_REQUEST_UI ||
        abi_check->tbt1_magic != S90_TBT1_MAGIC) {
        return 1u;
    }
    ihu_log_line("spec", kAltScreenHookSpecBanner);

    /* Step 1: Recover any stale `data\plane.own` from an abnormal power cut before touching DU1 */
    ihu_recover_residual_plane_lease();

    /* Step 2: Enforce Gate 1 binary fingerprint + 6 real prologues + 42-span FNV-1a hard lock */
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

    if (g_api.VirtualAlloc) {
        au_scratch = (uint8_t *)g_api.VirtualAlloc(
            NULL, S90_ALTSCREEN_RING_CAPACITY, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
        );
    }
    ihu_init_altscreen_ipc_mailbox();
    ihu_init_tbt_udp_receiver();

    /* Step 3: Continuous background decode & render loop — NEVER exits on CSD `state=2/6/7`! */
    while (!g_terminate_requested) {
        if (hDipo) {
            ihu_gate2_preclaim_dipo_screen_owner(hDipo);
        }
        ihu_poll_tbt_udp_telemetry();

        if (g_ipc && g_ipc->stream_111_active && au_scratch) {
            /* Track new stream generation or updated SPS/PPS `avcC` configuration */
            if (g_ipc->session_generation != g_idr_wd.last_seen_generation) {
                g_idr_wd.last_seen_generation = g_ipc->session_generation;
                g_idr_wd.consecutive_p_frames = 0u;
                g_idr_wd.vcp3_ready_frames = 0u;
                g_idr_wd.session_poke_count = 0u;
                need_idr = 1;
                last_avcc_crc = 0u;
            }

            if (g_ipc->avcc_len >= 8u && g_ipc->avcc_len <= sizeof(g_ipc->avcc_bytes)) {
                uint32_t avcc_n = g_ipc->avcc_len;
                uint32_t crc = ihu_crc32_update(0u, g_ipc->avcc_bytes, avcc_n);
                if (crc != last_avcc_crc) {
                    uint32_t parsed_w = ALTSCREEN_STREAM_WIDTH;
                    uint32_t parsed_h = ALTSCREEN_STREAM_HEIGHT;
                    uint32_t n_cfg = s90_avcc_config_to_annexb(
                        g_ipc->avcc_bytes, avcc_n, annexb_cfg, sizeof(annexb_cfg), &parsed_w, &parsed_h
                    );
                    if (n_cfg > 0u) {
                        last_avcc_crc = crc;
                        annexb_cfg_len = n_cfg;
                        cfg_pending_len = n_cfg;
                        stream_w = parsed_w;
                        stream_h = parsed_h;
                        need_idr = 1;
                        (void)ihu_omx_open_decoder(stream_w, stream_h);
                    }
                }
            }

            /* Consume all queued H.264 access units from wrap-safe circular IPC ring */
            while (!g_terminate_requested) {
                uint32_t w_off = g_ipc->write_offset;
                uint32_t r_off = g_ipc->read_offset;
                uint32_t used = w_off - r_off;
                uint8_t hdr_le[4];
                uint32_t au_len, aligned_step;
                int has_idr = 0;

                if (used == 0u) break;
                if (used > S90_ALTSCREEN_RING_CAPACITY || used < 4u) {
                    /* Ring overrun recovery: resync to write head and request fresh IDR */
                    g_ipc->read_offset = w_off;
                    need_idr = 1;
                    cfg_pending_len = annexb_cfg_len;
                    ihu_trigger_altscreen_force_keyframe("ipc_ring_overrun_resync");
                    break;
                }

                ihu_ipc_ring_copy_out(r_off, hdr_le, 4u);
                au_len = (uint32_t)hdr_le[0] | ((uint32_t)hdr_le[1] << 8) |
                         ((uint32_t)hdr_le[2] << 16) | ((uint32_t)hdr_le[3] << 24);
                aligned_step = 4u + ((au_len + 3u) & ~3u);
                if (au_len == 0u || au_len > (S90_ALTSCREEN_RING_CAPACITY - 8u) || aligned_step > used) {
                    g_ipc->read_offset = w_off;
                    need_idr = 1;
                    break;
                }

                ihu_ipc_ring_copy_out(r_off + 4u, au_scratch, au_len);
                g_ipc->read_offset = r_off + aligned_step;

                if (!s90_avcc_au_to_annexb_inplace(au_scratch, au_len, &has_idr)) {
                    continue;
                }
                if (need_idr) {
                    if (!has_idr) {
                        g_idr_wd.consecutive_p_frames += 1u;
                        if (g_idr_wd.consecutive_p_frames >= ALTSCREEN_IDR_PFRAME_STARVE_LIMIT) {
                            ihu_trigger_altscreen_force_keyframe("pframe_starvation_ge_15_awaiting_idr");
                        }
                        continue;
                    }
                    need_idr = 0;
                    g_idr_wd.consecutive_p_frames = 0u;
                    g_idr_wd.awaiting_idr = 0u;
                }

                if (!g_omx.running && !ihu_omx_open_decoder(stream_w, stream_h)) {
                    break;
                }
                if (ihu_omx_feed_annexb_au(annexb_cfg, cfg_pending_len, au_scratch, au_len)) {
                    cfg_pending_len = 0u;
                } else {
                    ihu_omx_close_decoder();
                    cfg_pending_len = annexb_cfg_len;
                    need_idr = 1;
                    break;
                }
                ihu_omx_drain_and_render_du1();
            }

            ihu_omx_drain_and_render_du1();
        } else if (g_omx.running || g_plane_leased) {
            /* Stream 111 inactive: release DU1 back to stock DIM cluster surface cleanly */
            ihu_omx_close_decoder();
            ihu_release_du1_plane_lease();
            need_idr = 1;
        }

        if (g_ipc_data_evt && g_api.WaitForSingleObject) {
            g_api.WaitForSingleObject(g_ipc_data_evt, 16u);
        } else {
            g_api.Sleep(16u);
        }
    }

    ihu_omx_close_decoder();
    ihu_close_tbt_udp_receiver();
    ihu_shutdown_du1_offscreen_surfaces();
    if (g_omx.state_evt) g_api.CloseHandle(g_omx.state_evt);
    if (g_omx.in_evt)    g_api.CloseHandle(g_omx.in_evt);
    if (g_omx.out_evt)   g_api.CloseHandle(g_omx.out_evt);
    if (g_omx.lock_inited && g_api.DeleteCriticalSection) {
        g_api.DeleteCriticalSection(&g_omx.lock);
        g_omx.lock_inited = 0;
    }
    if (au_scratch && g_api.VirtualFree) {
        g_api.VirtualFree(au_scratch, 0u, MEM_RELEASE);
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
    if (g_ipc_data_evt && g_api.EventModify) {
        g_api.EventModify(g_ipc_data_evt, WINCE_EVENT_SET);
    }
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
    ihu_log_line("boot", "S90DimAltScreen v" S90_DIM_SIDELOAD_VERSION_NAME " (Pkg=0x000000CA, PN=" S90_DIM_SIDELOAD_PART_NUMBER ") started");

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
