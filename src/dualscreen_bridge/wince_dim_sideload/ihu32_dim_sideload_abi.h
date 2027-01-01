/*
 * ihu32_dim_sideload_abi.h
 *
 * Clean-Room Freestanding WinCE 7.00 (Build 2824) ARMv7 ABI & Firmware Constants
 * for 2020 Volvo S90 IHU v3.2 (ECU 0x1201, SWLM = 32326220 AA) Left 12.3" DIM
 * CarPlay altScreen (streamType = 111) Sideload Daemon (`S90DimAltScreen.exe`).
 *
 * Hard Invariants:
 *   1. Static PE `.idata` imports ONLY `LoadLibraryW` and `GetProcAddressA` from `coredll.dll`.
 *   2. `toolhelp.dll`, `ws2.dll`, `QtVictoriaIF.dll`, `GraphicsLib.dll`, `PhysicalMemory.dll`,
 *      and `libomxr_core.dll` are resolved strictly at runtime.
 *   3. Soft-float integer-register AAPCS (`r0..r3`), zero `float` parameters across DLL boundaries,
 *      zero hardware `sdiv`/`udiv`/`vfma` instructions (`-mcpu=cortex-a9 -marm -mno-movt`).
 *   4. Zero inline code modification inside `DiPO.exe` / `DipoClient.dll`: hooks operate strictly
 *      via `[server + 0x1C]`, `[server + 0x24]`, and `[session + 0x48]` delegate function pointers
 *      after passing 4-tier binary + 42-span instruction integrity verification.
 */

#ifndef IHU32_DIM_SIDELOAD_ABI_H
#define IHU32_DIM_SIDELOAD_ABI_H

#include <stddef.h>
#include <stdint.h>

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
#define PAGE_EXECUTE_READWRITE      0x00000040u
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

/* WinSock2 (`ws2.dll`) constants */
#define WINCE_INVALID_SOCKET        0xFFFFFFFFu
#define WINCE_FIONBIO               0x8004667Eu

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

/* Gate 2: `DiPO.exe` (`0x4971FD1F`) Global State VAs, IAT Anchor & Screen Owner Pre-Claim */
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

/* Gate 3: `DipoClient.dll` (`AirPlay/280.33.12.2`, `CRC32=0x5190434B`) Real Entry RVAs & Helpers */
#define DIPOCLIENT_RVA_SERVER_COPY_PROP     0x00001FB8u  /* Function entry: 0xE92D41F0 (push {r4-r8, lr}) */
#define DIPOCLIENT_RVA_INFO_DISPLAYS_BRANCH 0x00001FCCu  /* Expected ARM word: 0xE59F1134 */
#define DIPOCLIENT_RVA_SETUP_STREAMS_ENTRY  0x00002E70u  /* Function entry: 0xE92D4FF0 (push {r4-r11, lr}) */
#define DIPOCLIENT_RVA_SETUP_STREAM_GATE    0x00002F10u  /* Expected ARM word: 0xE3580064 (cmp r8, #100) */
#define DIPOCLIENT_RVA_REQUEST_UI           0x000730E8u  /* Function entry: 0xE92D47F0 (dipo_command_request_ui) */
#define DIPOCLIENT_RVA_DELEGATE_COPY_PROP   0x00074540u  /* Function entry: 0xE92D4FF0 ([server + 0x1C]) */
#define DIPOCLIENT_RVA_DELEGATE_SESS_CREATE 0x0007956Cu  /* Function entry: 0xE92D47F0 ([server + 0x24]) */
#define DIPOCLIENT_RVA_DELEGATE_SETUP       0x00074E2Cu  /* Function entry: 0xE92D4FF0 ([session + 0x48]) */
#define DIPOCLIENT_RVA_SEND_H264_SRC_FILTER 0x0007AA70u  /* Function entry: 0xE92D41F0 */
#define DIPOCLIENT_RVA_G_CLIENT_PTR         0x000A2838u  /* Global pointer -> client (+0x00 = AirPlayReceiverServerRef) */

#define DIPOCLIENT_INSN_01FB8               0xE92D41F0u
#define DIPOCLIENT_INSN_02E70               0xE92D4FF0u
#define DIPOCLIENT_INSN_730E8               0xE92D47F0u
#define DIPOCLIENT_INSN_74540               0xE92D4FF0u
#define DIPOCLIENT_INSN_7956C               0xE92D47F0u
#define DIPOCLIENT_INSN_74E2C               0xE92D4FF0u

/* Verified `DipoClient.dll` internal CoreFoundation, Crypto, Socket & Command RVAs */
#define DIPOCLIENT_RVA_INFO_CALLSITE_LR     0x00007594u
#define DIPOCLIENT_RVA_SETUP_OUTER_LR       0x00008080u
#define DIPOCLIENT_RVA_SETUP_INNER_LR       0x0001622Cu
#define DIPOCLIENT_RVA_ADD_STREAM_RESP      0x0000BEF0u
#define DIPOCLIENT_RVA_DERIVE_CHACHA_KEY    0x0000C248u
#define DIPOCLIENT_RVA_SEND_COMMAND         0x0000E470u
#define DIPOCLIENT_RVA_DERIVE_SAP_AES_KEY   0x00018580u
#define DIPOCLIENT_RVA_CFRELEASE            0x0001C5E4u
#define DIPOCLIENT_RVA_CFARRAY_GET_TYPEID   0x0001C614u
#define DIPOCLIENT_RVA_CFARRAY_CREATE_MUT   0x0001C6D0u
#define DIPOCLIENT_RVA_CFARRAY_GET_COUNT    0x0001C720u
#define DIPOCLIENT_RVA_CFARRAY_APPEND_VAL   0x0001C768u
#define DIPOCLIENT_RVA_CFDICT_GET_TYPEID    0x0001CA5Cu
#define DIPOCLIENT_RVA_CFDICT_CREATE_MUT    0x0001CA60u
#define DIPOCLIENT_RVA_CFDICT_GET_VAL       0x0001CAD4u
#define DIPOCLIENT_RVA_CFDICT_SET_VAL       0x0001CAF8u
#define DIPOCLIENT_RVA_CFSTR_CREATE_CSTR    0x0001CCA4u
#define DIPOCLIENT_RVA_CFARRAY_GET_TYPED    0x00025D54u
#define DIPOCLIENT_RVA_CFDICT_GET_INT64     0x00026118u
#define DIPOCLIENT_RVA_CFDICT_GET_TYPED     0x00026160u
#define DIPOCLIENT_RVA_CFDICT_SET_INT64     0x0002762Cu
#define DIPOCLIENT_RVA_AES_CTR_UPDATE       0x0002A864u
#define DIPOCLIENT_RVA_AES_CTR_FINAL        0x0002AA70u
#define DIPOCLIENT_RVA_AES_CTR_INIT         0x0002ADD0u
#define DIPOCLIENT_RVA_CHACHA_INIT_64X64    0x0002C264u
#define DIPOCLIENT_RVA_CHACHA_ADD_AAD       0x0002C878u
#define DIPOCLIENT_RVA_CHACHA_DECRYPT       0x0002C920u
#define DIPOCLIENT_RVA_CHACHA_VERIFY        0x0002CAF0u
#define DIPOCLIENT_RVA_OPEN_TCP_LISTENER    0x000543E4u

/* Verified `DipoClient.dll` Static CFString & Callback Struct RVAs */
#define DIPOCLIENT_RVA_K_TYPE               0x0007E14Cu
#define DIPOCLIENT_RVA_K_UUID               0x0007E39Cu
#define DIPOCLIENT_RVA_K_DISPLAYS           0x0007E460u
#define DIPOCLIENT_RVA_K_STREAMS            0x0007E8F8u
#define DIPOCLIENT_RVA_K_FEATURES           0x0007EC34u
#define DIPOCLIENT_RVA_K_PARAMS             0x0007F38Cu
#define DIPOCLIENT_RVA_K_VEHICLE_INFO       0x0007F410u
#define DIPOCLIENT_RVA_K_EXTENDED_FEATURES  0x0007F5CCu
#define DIPOCLIENT_RVA_K_STREAM_CONN_ID     0x0007FC48u
#define DIPOCLIENT_RVA_K_URL                0x00080BFCu
#define DIPOCLIENT_RVA_K_FORCE_KEYFRAME     0x000811ACu
#define DIPOCLIENT_RVA_K_DATA_PORT          0x00081A98u
#define DIPOCLIENT_RVA_K_HEIGHT_PIXELS      0x00081FF4u
#define DIPOCLIENT_RVA_K_WIDTH_PIXELS       0x0008200Cu
#define DIPOCLIENT_RVA_K_HEIGHT_PHYSICAL    0x00082020u
#define DIPOCLIENT_RVA_K_WIDTH_PHYSICAL     0x00082038u
#define DIPOCLIENT_RVA_K_MAX_FPS            0x00082050u
#define DIPOCLIENT_RVA_K_ARRAY_CBS          0x00082E68u
#define DIPOCLIENT_RVA_K_DICT_KEY_CBS       0x00082E90u
#define DIPOCLIENT_RVA_K_DICT_VAL_CBS       0x00082EA8u

#define AIRPLAY_SERVER_DELEGATE_COPYPROP_OFF    0x1Cu
#define AIRPLAY_SERVER_DELEGATE_SESSCREATE_OFF  0x24u
#define AIRPLAY_SESSION_DELEGATE_SETUP_OFF      0x48u
#define AIRPLAY_SESSION_ADDR_FAMILY_OFF         0x94u
#define AIRPLAY_SESSION_SAP_KEY_OFF             0x11Cu
#define AIRPLAY_SESSION_PAIR_VERIFY_OFF         0x310u

#define AIRPLAY_STREAM_TYPE_MAIN_VIDEO      110u
#define AIRPLAY_STREAM_TYPE_ALTSCREEN       111u
#define CF_STRING_ENCODING_UTF8             0x08000100u

/* CarPlay `displays[1]` (`altScreen`) Negotiated Geometry & UUID (Aligned with real-car bplist & iOS 17+ CarKit) */
#define ALTSCREEN_DISPLAY_UUID              "b8000000-5056-4d41-8000-0000000000b8"
#define ALTSCREEN_CLUSTER_URL               "maps:/car/instrumentcluster?showETA=yes&maneuverLayout=topAligned"
#define ALTSCREEN_EXT_FEATURE_0             "altScreen"
#define ALTSCREEN_EXT_FEATURE_1             "viewAreas"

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
#define IHU32_DU_MMIO_PHYS                  0xFEB00000u /* R-Car H2 Display Unit MMIO base */
#define IHU32_DU_MMIO_BYTES                 0x00070000u
#define IHU32_CPG_CLOCKS_PHYS               0xE6150000u /* R-Car H2 CPG MSTPSR7 (+0x1C4) */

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
 * 3. Hardware, OMX IL & Remote `DiPO.exe` Hook Shared Structures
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

/* Remote Shared Memory & Thunk Block Allocated Inside `DiPO.exe` via `VirtualAllocEx` */
#define S90_REMOTE_HOOK_MAGIC               0x53393032u /* "S902" */
#define S90_THIRD_PARTY_LYSVIEW_MAGIC_MASK  0xFFFFFF00u
#define S90_THIRD_PARTY_LYSVIEW_MAGIC_BASE  0x50414D00u /* "MAP*" used by Lysview Dual */
#define S90_REMOTE_SCRATCH_BYTES            0x00080000u /* 512 KiB per-frame decrypt buffer */
#define S90_REMOTE_RING_BYTES               0x00100000u /* 1 MiB power-of-two decrypted AU ring */
#define S90_REMOTE_AVCC_MAX_BYTES           512u

enum {
    S90_HOOK_IDX_INFO    = 0,
    S90_HOOK_IDX_SESSION = 1,
    S90_HOOK_IDX_SETUP   = 2,
    S90_HOOK_COUNT       = 3
};

enum {
    S90_REM_API_CREATE_THREAD = 0,
    S90_REM_API_WAIT_SINGLE   = 1,
    S90_REM_API_CLOSE_HANDLE  = 2,
    S90_REM_API_ACCEPT        = 3,
    S90_REM_API_RECV          = 4,
    S90_REM_API_CLOSESOCKET   = 5,
    S90_REM_API_IOCTLSOCKET   = 6,
    S90_REM_API_SELECT        = 7,
    S90_REM_API_COUNT         = 8
};

typedef struct {
    uint32_t magic;                             /* S90_REMOTE_HOOK_MAGIC (0x53393032) */
    uint32_t total_alloc_bytes;
    uint32_t lib_base;                          /* Runtime base of DipoClient.dll inside DiPO.exe */
    uint32_t thunks[S90_HOOK_COUNT][4];         /* ARM32: ldr r12,[pc]; ldr pc,[pc]; shared_va; fn_va */
    uint32_t sys_apis[S90_REM_API_COUNT];       /* XIP coredll.dll + ws2.dll function VAs */
    uint32_t reader_entry_va;                   /* Remote VA of s90_remote_stream_reader */

    uint32_t width_px;
    uint32_t height_px;
    uint32_t width_mm;
    uint32_t height_mm;
    uint32_t max_fps;
    uint32_t safe_rect[4];                      /* originX, originY, width, height */
    uint8_t *scratch_ptr;                       /* Remote VA of 512 KiB frame buffer */
    uint8_t *ring_ptr;                          /* Remote VA of 1 MiB circular ring */

    /* Embedded ASCII keys so remote PIC code references ZERO external `.rodata` pointers */
    char k_initial_url[16];
    char k_enabled_features[20];
    char k_alt_screen[12];
    char k_view_areas[12];
    char k_initial_view_area[20];
    char k_origin_x[16];
    char k_origin_y[16];
    char k_safe_area[12];
    char k_show_ui[12];
    char k_display_uuid[16];
    char display_uuid[44];
    char initial_url[96];

    /* Bidirectional control & telemetry counters */
    volatile uint32_t hook_enabled;
    volatile uint32_t force_keyframe_pending;
    volatile uint32_t info_count;
    volatile uint32_t session_count;
    volatile uint32_t setup_count;
    volatile uint32_t setup_111_count;
    volatile uint32_t stream_open_count;
    volatile uint32_t stream_close_count;
    volatile uint32_t keepalive_count;
    volatile uint32_t auth_fail_count;
    volatile uint32_t data_port;
    volatile uint32_t last_error;
    volatile uint32_t cipher_mode;              /* 0=none, 1=AES-128-CTR, 2=ChaCha20-Poly1305 */

    uint32_t active_session;
    uint32_t reader_thread;
    uint32_t listener_sock;
    uint32_t conn_sock;
    uint32_t aes_ctx[16];
    uint32_t chacha_ctx[72];
    uint8_t  stream_key[32];
    uint8_t  stream_iv[16];
    uint8_t  chacha_nonce[8];
    uint8_t  frame_hdr[128];

    volatile uint32_t avcc_len;
    uint8_t           avcc_bytes[S90_REMOTE_AVCC_MAX_BYTES];
    volatile uint32_t ring_put;                 /* Monotonic byte counter written into ring_ptr */
    volatile uint32_t ring_stream_start;        /* Snapshot of ring_put at current TCP stream start */
} S90DipoRemoteShared;

/* Local Diagnostic Mirror Block (`Local\S90DimAltScreen111IPC`) for External Telemetry & Tests */
#define S90_ALTSCREEN_IPC_NAME_W            L"Local\\S90DimAltScreen111IPC"
#define S90_ALTSCREEN_IPC_MAGIC             0x3131314Du /* "M111" LE */

typedef struct {
    uint32_t magic;                     /* 0x3131314D ("M111") */
    uint32_t hook_abi_version;          /* 3 */
    uint32_t dipo_crc32;                /* 0x97269BC9 */
    uint32_t dipo_code_sum;             /* 0x4971FD1F */
    uint32_t dipoclient_crc32;          /* 0x5190434B */
    uint32_t dipoclient_fnv1a_42;       /* 0x9962823B */
    uint32_t hook_rva_copy_prop;        /* 0x00074540 ([server + 0x1C]) */
    uint32_t hook_rva_sess_created;     /* 0x0007956C ([server + 0x24]) */
    uint32_t hook_rva_sess_setup;       /* 0x00074E2C ([session + 0x48]) */
    uint32_t remote_block_va;           /* Remote VA in DiPO.exe (0 if passive standby) */
    uint32_t coexistence_standby;       /* 1 if third-party hook detected */
    uint32_t stream_111_active;
    uint32_t frames_received;
    uint32_t frames_decoded;
    uint32_t frames_drawn_du1;
    uint32_t force_keyframe_pokes;
    uint32_t active_du1_phys0;
    uint32_t active_du1_phys1;
    char     target_display_uuid[64];
    char     last_force_keyframe_json[192];
} S90DimAltScreenStatusIpc;

#endif /* IHU32_DIM_SIDELOAD_ABI_H */
