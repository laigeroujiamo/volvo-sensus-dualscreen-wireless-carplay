/*
 * ihu32_dim_sideload_abi.h
 *
 * Clean-Room Freestanding WinCE 7.00 (Build 2824) ARMv7 ABI & Firmware Constants
 * for 2020 Volvo S90 IHU v3.2 (ECU 0x1201, SWLM = 32326220 AA) Left 12.3" DIM
 * CarPlay altScreen (streamType = 111) Sideload Daemon (`S90DimAltScreen.exe`).
 *
 * Hard Invariants:
 *   1. Static PE `.idata` imports ONLY `LoadLibraryW` and `GetProcAddressA` from `coredll.dll`.
 *   2. `toolhelp.dll`, `QtVictoriaIF.dll`, `GraphicsLib.dll`, `PhysicalMemory.dll`, and
 *      `libomxr_core.dll` are resolved strictly at runtime via `LoadLibraryW` + `GetProcAddressA`.
 *   3. Soft-float integer-register AAPCS (`r0..r3`), zero `float` parameters across DLL boundaries,
 *      zero hardware `sdiv`/`udiv`/`vfma` instructions (`-mcpu=cortex-a9 -marm -mno-movt`).
 */

#ifndef IHU32_DIM_SIDELOAD_ABI_H
#define IHU32_DIM_SIDELOAD_ABI_H

#include <stddef.h>
#include <stdint.h>

/* Freestanding memory primitives implemented in s90_dim_altscreen_svc.c */
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
int   memcmp(const void *a, const void *b, size_t n);

/* -------------------------------------------------------------------------
 * 1. WinCE 7 Base Types, Constants & IAT Bootstrap Symbols
 * ------------------------------------------------------------------------- */

typedef uint16_t WCHAR;
typedef uint32_t DWORD;
typedef int32_t  LONG;
typedef int32_t  BOOL;
typedef uint8_t  BYTE;
typedef uint16_t WORD;
typedef void    *HANDLE;
typedef void    *HMODULE;
typedef void    *LPVOID;
typedef const void *LPCVOID;
typedef int (*FARPROC)(void);

#define INVALID_HANDLE_VALUE        ((HANDLE)(uintptr_t)0xFFFFFFFFu)
#define GENERIC_READ                0x80000000u
#define GENERIC_WRITE               0x40000000u
#define FILE_SHARE_READ             0x00000001u
#define FILE_SHARE_WRITE            0x00000002u
#define CREATE_ALWAYS               2u
#define OPEN_EXISTING               3u
#define OPEN_ALWAYS                 4u
#define FILE_ATTRIBUTE_NORMAL       0x00000080u
#define FILE_BEGIN                  0u
#define FILE_END                    2u

#define PAGE_READWRITE              0x00000004u
#define MEM_COMMIT                  0x00001000u
#define MEM_RESERVE                 0x00002000u
#define MEM_RELEASE                 0x00008000u

#define FILE_MAP_WRITE              0x00000002u
#define FILE_MAP_READ               0x00000004u
#define FILE_MAP_ALL_ACCESS         0x000F001Fu

#define WAIT_OBJECT_0               0x00000000u
#define WAIT_TIMEOUT                0x00000102u
#define ERROR_ALREADY_EXISTS        183u

/* WinCE 7 `EventModify(h, func)` — SetEvent/ResetEvent/PulseEvent are NOT coredll exports! */
#define WINCE_EVENT_PULSE           1u
#define WINCE_EVENT_RESET           2u
#define WINCE_EVENT_SET             3u

/* WinCE 7 `toolhelp.dll` snapshot flags & structures */
#define TH32CS_SNAPPROCESS          0x00000002u
#define TH32CS_SNAPMODULE           0x00000008u
#define TH32CS_SNAPNOHEAPS          0x40000000u
#define WINCE_MAX_PATH              260u

typedef HMODULE (*PFN_LoadLibraryW)(const WCHAR *lpLibFileName);
typedef FARPROC (*PFN_GetProcAddressA)(HMODULE hModule, const char *lpProcName);

/* Provided directly by wince_arm_pe.py PE32 `.idata` IAT slots */
extern PFN_LoadLibraryW    __imp_LoadLibraryW;
extern PFN_GetProcAddressA __imp_GetProcAddressA;

typedef struct {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    WCHAR szCSDVersion[128];
} WINCE_OSVERSIONINFOW;

typedef struct {
    DWORD   dwSize;
    DWORD   cntUsage;
    DWORD   th32ProcessID;
    DWORD   th32DefaultHeapID;
    DWORD   th32ModuleID;
    DWORD   cntThreads;
    DWORD   th32ParentProcessID;
    LONG    pcPriClassBase;
    DWORD   dwFlags;
    WCHAR   szExeFile[WINCE_MAX_PATH];
    DWORD   th32MemoryBase;
    DWORD   th32AccessKey;
} WINCE_PROCESSENTRY32W;

typedef struct {
    DWORD   dwSize;
    DWORD   th32ModuleID;
    DWORD   th32ProcessID;
    DWORD   GlblcntUsage;
    DWORD   ProccntUsage;
    BYTE   *modBaseAddr;
    DWORD   modBaseSize;
    HMODULE hModule;
    WCHAR   szModule[WINCE_MAX_PATH];
    WCHAR   szExePath[WINCE_MAX_PATH];
    DWORD   dwFlags;
} WINCE_MODULEENTRY32W;

/* -------------------------------------------------------------------------
 * 2. IHU v3.2 (SWLM = 32326220 AA) Binary-Verified Fingerprints & Real RVAs
 * ------------------------------------------------------------------------- */

#define IHU32_EXPECTED_WINCE_BUILD          2824u

/* Sideload Slot Identity (Zero collision with 0xC1/0xC8/0xC9/0xB9/0xE9) */
#define S90_DIM_SIDELOAD_PACKAGE_ID         0x000000CAu
#define S90_DIM_SIDELOAD_PART_NUMBER        "99536202AA"
#define S90_DIM_SIDELOAD_VERSION_NAME       "1.1.0"
#define S90_DIM_SIDELOAD_DATA_DIR_W         L"\\HDD3\\Qt\\0x000000CA\\data"
#define S90_DIM_PLANE_LEASE_PATH_W          L"\\HDD3\\Qt\\0x000000CA\\data\\plane.own"
#define S90_DIM_LOCAL_LOG_PATH_W            L"\\HDD3\\Qt\\0x000000CA\\data\\S90DimAltScreen.log"

/* Gate 1: Mandatory Binary Fingerprints for `\SD2\APL\DiPO.exe` & `\SD2\APL\DipoClient.dll` */
#define DIPO_EXE_PATH_W                     L"\\SD2\\APL\\DiPO.exe"
#define DIPO_EXE_EXPECTED_SIZE              799232u
#define DIPO_EXE_EXPECTED_CRC32             0x97269BC9u
#define DIPO_EXE_EXPECTED_CODE_SUM          0x4971FD1Fu
#define DIPO_EXE_IMAGE_BASE                 0x00010000u

#define DIPOCLIENT_DLL_PATH_W               L"\\SD2\\APL\\DipoClient.dll"
#define DIPOCLIENT_EXPECTED_CRC32           0x5190434Bu
#define DIPOCLIENT_EXPECTED_42SPAN_FNV1A    0x9962823Bu

/* Gate 2: `DiPO.exe` (`0x4971FD1F`) Global State VAs & Real Function Entry Prologues */
#define DIPO_VA_IAT_REQUEST_UI              0x000BF124u  /* IAT slot -> DipoClient.dll!dipo_command_request_ui */
#define DIPO_VA_NOTIFY_MODES_CHANGED        0x0003268Cu  /* Entry prologue: 0xE1A0C00D (mov ip, sp) */
#define DIPO_INSN_NOTIFY_MODES_CHANGED      0xE1A0C00Du
#define DIPO_VA_G_CLIENT_HANDLE             0x000D038Cu  /* DiPOHandle g_dipoClient */
#define DIPO_VA_G_SESSION_STATE             0x000D0390u  /* 2=handshake, 3/4=active */
#define DIPO_VA_G_APP_SCREEN                0x000D03A8u  /* DiPOAppScreen *g_dipoScreen */
#define DIPO_VA_G_NIGHT_MODE                0x000D03D0u  /* 0=Day, 1=Night */
#define DIPO_VA_G_HMI_STATUS                0x000C2ADCu  /* 0=RVC,1=Tel,2=Media,3=CarPlay,5=Popup,6=Other */

#define DIPO_SCREEN_OWNER_OFFSET            0x1Cu
#define DIPO_SCREEN_OWNER_CAR               0u
#define DIPO_SCREEN_OWNER_PHONE             3u           /* Pre-setting 3 skips requestApplicationScreenChange(true)! */

/* Gate 3: `DipoClient.dll` (`AirPlay/280.33.12.2`, `CRC32=0x5190434B`) Real Function Entry RVAs */
#define DIPOCLIENT_RVA_SERVER_COPY_PROP     0x00001FB8u  /* Function entry: 0xE92D41F0 (push {r4-r8, lr}) */
#define DIPOCLIENT_RVA_SETUP_STREAMS_ENTRY  0x00002E70u  /* Function entry: 0xE92D4FF0 (push {r4-r11, lr}) */
#define DIPOCLIENT_RVA_REQUEST_UI           0x000730E8u  /* Function entry: 0xE92D47F0 (dipo_command_request_ui) */
#define DIPOCLIENT_RVA_DELEGATE_COPY_PROP   0x00074540u  /* Function entry: 0xE92D4FF0 ([server + 0x1C]) */
#define DIPOCLIENT_RVA_DELEGATE_SESS_CREATE 0x0007956Cu  /* Function entry: 0xE92D47F0 ([server + 0x24]) */
#define DIPOCLIENT_RVA_DELEGATE_SETUP       0x00074E2Cu  /* Function entry: 0xE92D4FF0 ([session + 0x48]) */
#define DIPOCLIENT_RVA_SEND_H264_SRC_FILTER 0x0007AA70u  /* Function entry: 0xE92D41F0 */

#define DIPOCLIENT_INSN_01FB8               0xE92D41F0u
#define DIPOCLIENT_INSN_02E70               0xE92D4FF0u
#define DIPOCLIENT_INSN_730E8               0xE92D47F0u
#define DIPOCLIENT_INSN_74540               0xE92D4FF0u
#define DIPOCLIENT_INSN_7956C               0xE92D47F0u
#define DIPOCLIENT_INSN_74E2C               0xE92D4FF0u

#define AIRPLAY_SERVER_DELEGATE_COPYPROP_OFF    0x1Cu
#define AIRPLAY_SERVER_DELEGATE_SESSCREATE_OFF  0x24u
#define AIRPLAY_SESSION_DELEGATE_SETUP_OFF      0x48u

#define AIRPLAY_STREAM_TYPE_MAIN_VIDEO      110u
#define AIRPLAY_STREAM_TYPE_ALTSCREEN       111u

/* CarPlay `displays[1]` (`altScreen`) Negotiated Geometry & UUID (Aligned with real-car bplist & iOS 17+ CarKit) */
#define ALTSCREEN_DISPLAY_UUID              "b8000000-5056-4d41-8000-0000000000b8"
#define ALTSCREEN_CLUSTER_URL               "maps:/car/instrumentcluster/map"
#define ALTSCREEN_EXT_FEATURE_0             "altScreen"
#define ALTSCREEN_EXT_FEATURE_1             "viewAreas"

/* BMW iDrive 8.5-Style Translucent Micro-HUD Top Ribbon Geometry on `DU1` `640x480` */
#define DIM_MICRO_HUD_X                     96u
#define DIM_MICRO_HUD_Y                     44u
#define DIM_MICRO_HUD_WIDTH                 448u
#define DIM_MICRO_HUD_HEIGHT                38u

/* `S90TBT1` 168-Byte Real-Time iAP2 Route & Lane Guidance Sideband Datagram (`usb0` UDP `:55204`) */
#define S90_TBT1_MAGIC                      0x31544254u /* "TBT1" LE */
#define S90_TBT1_VERSION                    1u
#define S90_TBT1_UDP_PORT                   55204u
#define S90_TBT1_MAX_LANES                  8u
#define S90_TBT1_STALE_TIMEOUT_MS           15000u

#define S90_LANE_ARROW_STRAIGHT             0x01u
#define S90_LANE_ARROW_LEFT                 0x02u
#define S90_LANE_ARROW_RIGHT                0x04u
#define S90_LANE_ARROW_SLIGHT_LEFT          0x08u
#define S90_LANE_ARROW_SLIGHT_RIGHT         0x10u
#define S90_LANE_ARROW_UTURN                0x20u

typedef struct {
    uint32_t magic;               /* 0x31544254 ("TBT1" LE) */
    uint16_t version;             /* 1 */
    uint16_t payload_bytes;       /* 168 */
    uint32_t seq;                 /* Monotonic telemetry sequence */
    uint8_t  route_state;         /* 0=Inactive, 1=Active, 2=Arrived, 5=Rerouting, 6=Proceed */
    uint8_t  maneuver_type;       /* 0=None, 1=Straight, 2=Left, 3=Right, 4=SlightL, 5=SlightR, 6=UTurn, 7=Roundabout, 8=Arrived */
    uint8_t  maneuver_state;      /* 0=Continue, 1=Initial, 2=Prepare, 3=Execute */
    uint8_t  lanes_showing;       /* 0/1 */
    uint32_t maneuver_dist_m;     /* Distance to next maneuver (meters) */
    uint32_t step_initial_dist_m; /* Initial step distance for countdown progress bar */
    uint32_t total_remain_m;      /* Remaining total trip distance (meters) */
    uint32_t eta_remain_s;        /* Remaining travel time (seconds) */
    int16_t  turn_angle_deg;      /* Signed turn angle (-180..+180) */
    uint8_t  driving_side;        /* 0=RHT, 1=LHT */
    uint8_t  lane_count;          /* 0..8 */
    uint8_t  lane_status[8];      /* 0=NotRecommended, 1=Good, 2=Preferred */
    uint8_t  lane_arrows[8];      /* S90_LANE_ARROW_* bitmask per lane (left-to-right) */
    char     next_road[48];       /* UTF-8 NUL-terminated next road / maneuver summary */
    char     dist_text[24];       /* UTF-8 NUL-terminated localized distance string */
    char     source_app[24];      /* UTF-8 NUL-terminated active CarPlay nav app */
    char     current_road[16];    /* UTF-8 NUL-terminated current street */
    uint32_t crc32;               /* IEEE 802.3 CRC32 over preceding 164 bytes */
} S90Tbt1Packet;

typedef char s90_tbt1_size_assert[sizeof(S90Tbt1Packet) == 168 ? 1 : -1];

#define ALTSCREEN_STREAM_WIDTH              640u
#define ALTSCREEN_STREAM_HEIGHT             384u  /* 16px H.264 macroblock-aligned height sent by iPhone */
#define ALTSCREEN_STREAM_WIDTH_MM           115u
#define ALTSCREEN_STREAM_HEIGHT_MM          69u
#define ALTSCREEN_STREAM_MAX_FPS            30u
#define ALTSCREEN_STREAM_FEATURES           0u    /* Non-touch cluster display MUST be 0 (no primaryInputDevice) */
#define ALTSCREEN_SAFE_ORIGIN_X             96u
#define ALTSCREEN_SAFE_ORIGIN_Y             16u
#define ALTSCREEN_SAFE_WIDTH                448u
#define ALTSCREEN_SAFE_HEIGHT               352u
#define ALTSCREEN_NV12_FRAME_BYTES          368640u /* 640 * 384 * 3 / 2 */

/* Proactive AltScreen IDR Watchdog Thresholds (rate-limited so main screen is never flooded) */
#define ALTSCREEN_IDR_PFRAME_STARVE_LIMIT   15u     /* Trigger forceKeyFrame after >= 15 P-frames with 0 IDR */
#define ALTSCREEN_IDR_RETRY_COOLDOWN_MS     2500u   /* Cooldown between forceKeyFrame pokes */
#define ALTSCREEN_IDR_MAX_POKES_PER_STREAM  4u      /* Hard cap per stream session */

/* Gate 4: 12.3" DIM `DU1` (`GraphicsLib` + `PhysicalMemory.dll` & `DTD1:` Plane 2) */
#define IHU32_PHYS_RAM_START                0x40000000u /* R-Car H2 2 GiB DDR3 physical start */
#define IHU32_PHYS_RAM_END                  0xC0000000u /* R-Car H2 2 GiB DDR3 physical end */

#define NGFX_KIND_PRIMARY_SURFACE           0
#define NGFX_IDX_DIM_DU1                    1u
#define DIM_DU1_WIDTH                       640u
#define DIM_DU1_HEIGHT                      480u
#define DIM_DU1_ROW_STRIDE                  2560u
#define DIM_DU1_BUFFER_SPAN                 0x0012C000u /* 640 * 480 * 4 = 1,228,800 B */
#define DIM_DU1_STOCK_PHYS0_HINT            0x80700000u /* Verified stock DU1 Plane 2 phys0 on S90 IHU 3.2 */
#define DIM_DU1_STOCK_PHYS1_HINT            0x8082C000u /* Verified stock DU1 Plane 2 phys1 on S90 IHU 3.2 */
#define DIM_DU1_RENDER_TOP_Y                40u         /* Centers 640x384 below DIM top status line (480 / 12) */

#define DTD1_DEVICE_NAME_W                  L"DTD1:"
#define DTD1_VERSION_STRING_W               L"11.103"
#define DTD1_IOCTL_CHECK_VERSION            0x12090003u
#define DTD1_IOCTL_WRITE_REGS_ATOMIC        0x80000008u
#define DTD1_IOCTL_READ_REG                 0x8000000Cu
#define DTD1_REG_P2DSA0R                    0x000001B6u /* DU1 Plane 2 Ping Physical Address */
#define DTD1_REG_P2DSA1R                    0x000001B7u /* DU1 Plane 2 Pong Physical Address */
#define DTD1_REG_LAYER_ORDER                0x0000027Du /* Visible when (reg_0x27D & 0xF0) == 0x20 */
#define DTD1_ORDER_DIM_MAP_ACTIVE_MASK      0x000000F0u
#define DTD1_ORDER_DIM_MAP_ACTIVE_VAL       0x00000020u

/* QtVictoriaIF Widget States (Gate 4 keep-alive on hidden states 2 / 6 / 7) */
#define QVICIF_STATE_HIDDEN_2               2
#define QVICIF_STATE_HOME_TILE_3            3
#define QVICIF_STATE_FULLSCREEN_4           4
#define QVICIF_STATE_LIBRARY_5              5
#define QVICIF_STATE_HIDDEN_6               6
#define QVICIF_STATE_HIDDEN_BACKGROUND_7    7

#define QVICIF_PAUSING_NO_CAPTURE           1
#define QVICIF_DRAWING_FIRST_DRAW_DONE      0
#define QVICIF_DRAWING_NO_DRAW              1

/* R-Car H2 OMX VCP3 Hardware H.264 Decoder (`\Windows\libomxr_core.dll`) */
#define OMXR_CORE_DLL_PATH_W                L"\\Windows\\libomxr_core.dll"
#define OMXR_H264_DECODER_COMPONENT_NAME    "OMX.RENESAS.VIDEO.DECODER.H264"
#define OMX_CMD_STATE_SET                   0u
#define OMX_STATE_LOADED                    1u
#define OMX_STATE_IDLE                      2u
#define OMX_STATE_EXECUTING                 3u
#define OMX_INDEX_PARAM_VIDEO_INIT          0x01000004u
#define OMX_INDEX_PARAM_PORT_DEFINITION     0x02000001u
#define OMX_INDEX_PARAM_VIDEO_PORT_FORMAT   0x06000001u
#define OMXR_MC_INDEX_PARAM_VIDEO_REORDER   0x7F004000u /* bReorder = 0 eliminates 33..66 ms B-frame holdback */
#define OMXR_MC_INDEX_PARAM_STREAM_UNIT     0x7F005000u /* unit = 0 whole access-unit input */
#define OMX_COLOR_FORMAT_YUV420_SEMIPLANAR  0x15u       /* 21 = OMX_COLOR_FormatYUV420SemiPlanar (NV12) */
#define OMX_BUFFERFLAG_EOS                  0x01u
#define OMX_BUFFERFLAG_ENDOFFRAME           0x10u
#define OMX_ERR_NOT_READY                   ((int32_t)0x80001011u)

/* -------------------------------------------------------------------------
 * 3. Hardware, OMX IL & Shared-Memory IPC Structures
 * ------------------------------------------------------------------------- */

/* 28-byte `<7I` atomic dual-register write payload for `DTD1:` `IOCTL 0x80000008` */
typedef struct {
    uint32_t count;     /* Must be 2 for atomic P2DSA0R + P2DSA1R update */
    uint32_t reg0;      /* DTD1_REG_P2DSA0R (0x1B6) */
    uint32_t val0;
    uint32_t mask0;     /* 0xFFFFFFFF */
    uint32_t reg1;      /* DTD1_REG_P2DSA1R (0x1B7) */
    uint32_t val1;
    uint32_t mask1;     /* 0xFFFFFFFF */
} Dtd1AtomicPairWrite;

/* Persistent `data\plane.own` Crash-Recovery Lease Record */
#define PLANE_LEASE_MAGIC                   0x4E574F50u /* "POWN" LE */
#define PLANE_LEASE_VERSION                 1u

typedef struct {
    uint32_t magic;         /* PLANE_LEASE_MAGIC (0x4E574F50) */
    uint32_t version;       /* PLANE_LEASE_VERSION (1) */
    uint32_t package_id;    /* 0x000000CA */
    uint32_t orig_p2dsa0r;  /* Stock 0x1B6 physical scanout address */
    uint32_t orig_p2dsa1r;  /* Stock 0x1B7 physical scanout address */
    uint32_t leased_phys0;  /* Active custom double-buffer ping phys */
    uint32_t leased_phys1;  /* Active custom double-buffer pong phys */
    uint32_t crc32;         /* IEEE CRC32 over preceding 28 bytes */
} PlaneOwnLeaseRecord;

/* OpenMAX IL 1.1.2 `OMX_BUFFERHEADERTYPE` & `OMX_COMPONENTTYPE` (ABI-verified on `libomxr_core.dll`) */
typedef struct {
    uint32_t nSize;
    uint32_t nVersion;
    uint8_t *pBuffer;
    uint32_t nAllocLen;
    uint32_t nFilledLen;
    uint32_t nOffset;
    void    *pAppPrivate;
    void    *pPlatformPrivate;
    void    *pInputPortPrivate;
    void    *pOutputPortPrivate;
    void    *hMarkTargetComponent;
    void    *pMarkData;
    uint32_t nTickCount;
    uint32_t nPad64Align;
    uint32_t nTimeStampLo;
    uint32_t nTimeStampHi;
    uint32_t nFlags;
    uint32_t nOutputPortIndex;
    uint32_t nInputPortIndex;
} OmxBufferHeader;

typedef struct OmxComponent {
    uint32_t nSize;
    uint32_t nVersion;
    void    *pComponentPrivate;
    void    *pApplicationPrivate;
    void    *GetComponentVersion;
    int32_t (*SendCommand)(struct OmxComponent *, uint32_t cmd, uint32_t param, void *cmdData);
    int32_t (*GetParameter)(struct OmxComponent *, uint32_t idx, void *paramStruct);
    int32_t (*SetParameter)(struct OmxComponent *, uint32_t idx, void *paramStruct);
    void    *GetConfig;
    void    *SetConfig;
    void    *GetExtensionIndex;
    int32_t (*GetState)(struct OmxComponent *, uint32_t *outState);
    void    *ComponentTunnelRequest;
    void    *UseBuffer;
    int32_t (*AllocateBuffer)(struct OmxComponent *, OmxBufferHeader **ppBuf, uint32_t portIdx, void *appPriv, uint32_t sizeBytes);
    int32_t (*FreeBuffer)(struct OmxComponent *, uint32_t portIdx, OmxBufferHeader *pBuf);
    int32_t (*EmptyThisBuffer)(struct OmxComponent *, OmxBufferHeader *pBuf);
    int32_t (*FillThisBuffer)(struct OmxComponent *, OmxBufferHeader *pBuf);
} OmxComponent;

typedef char s90_omx_buf_abi_assert[__builtin_offsetof(OmxBufferHeader, nFlags) == 0x40 ? 1 : -1];
typedef char s90_omx_cmp_abi_assert[__builtin_offsetof(OmxComponent, EmptyThisBuffer) == 0x40 ? 1 : -1];

/* Shared IPC Block (`Local\S90DimAltScreen111IPC`) for H.264 Stream Transport & Keyframe Signaling */
#define S90_ALTSCREEN_IPC_NAME_W            L"Local\\S90DimAltScreen111IPC"
#define S90_ALTSCREEN_DATA_EVENT_W          L"Local\\S90DimAltScreen111DataEvt"
#define S90_ALTSCREEN_CMD_EVENT_W           L"Local\\S90DimAltScreen111CmdEvt"
#define S90_ALTSCREEN_IPC_MAGIC             0x3131314Du /* "M111" LE */
#define S90_ALTSCREEN_RING_CAPACITY         0x00080000u /* 512 KiB power-of-two decrypted H.264 AU ring */

#define ALTSCREEN_CMD_NONE                  0u
#define ALTSCREEN_CMD_FORCE_KEYFRAME        1u

typedef struct {
    uint32_t magic;                     /* 0x3131314D ("M111") */
    uint32_t hook_abi_version;          /* 3 */
    uint32_t dipo_crc32;                /* Verified 0x97269BC9 */
    uint32_t dipo_code_sum;             /* Verified 0x4971FD1F */
    uint32_t dipoclient_crc32;          /* Verified 0x5190434B */
    uint32_t dipoclient_fnv1a_42;       /* Verified 0x9962823B */
    uint32_t hook_rva_copy_prop;        /* 0x00074540 ([server + 0x1C]) */
    uint32_t hook_rva_sess_created;     /* 0x0007956C ([server + 0x24]) */
    uint32_t hook_rva_sess_setup;       /* 0x00074E2C ([session + 0x48]) */
    uint32_t stream_111_active;         /* 1 when streamType=111 session is active */
    uint32_t session_generation;        /* Increments on every new streamType=111 SETUP */
    uint32_t avcc_len;                  /* Cached SPS/PPS length (e.g. 39 bytes) */
    uint8_t  avcc_bytes[256];           /* Cached SPS/PPS from streamType=111 opcode=1 */
    volatile uint32_t write_offset;     /* Monotonic byte offset written into h264_ring */
    volatile uint32_t read_offset;      /* Monotonic byte offset consumed by OMX decoder */
    uint32_t frames_pushed;
    uint32_t idr_frames_pushed;
    uint32_t omx_decoded_frames;
    uint32_t du1_drawn_frames;
    uint32_t tbt_packets_accepted;
    uint32_t micro_hud_frames_blended;
    uint32_t last_tbt_rx_tick_ms;
    S90Tbt1Packet latest_tbt;
    /* Daemon -> Stream Producer reverse control mailbox (for rate-limited forceKeyFrame) */
    volatile uint32_t cmd_type;
    volatile uint32_t force_keyframe_req_seq;
    char     target_display_uuid[64];
    char     control_json_payload[192];
    uint8_t  h264_ring[S90_ALTSCREEN_RING_CAPACITY];
} S90DimAltScreenIpcBlock;

typedef struct {
    uint32_t last_seen_generation;
    uint32_t consecutive_p_frames;
    uint32_t vcp3_ready_frames;
    uint32_t du1_drawn_frames;
    uint32_t force_keyframe_sent_count;
    uint32_t session_poke_count;
    uint32_t last_force_keyframe_ms;
    uint32_t awaiting_idr;
    uint32_t attached_existing_session;
} AltScreenIdrWatchdog;

#ifndef S90_DIM_SIDELOAD_VERSION_NAME
#define S90_DIM_SIDELOAD_VERSION_NAME "1.1.0"
#endif

#endif /* IHU32_DIM_SIDELOAD_ABI_H */
