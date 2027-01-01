/*
 * altscreen_bridge.c — Offline Reversible Dual-Screen AirPlay + iAP2 Bridge for CarPlayBox_xxxx (V4.0.4_0913)
 *
 * Target ABI: ARMv7-A hard-float Linux musl (`armv7-unknown-linux-musleabihf`, EM_ARM=40, e_flags=0x05000400)
 * Loaded via LD_PRELOAD into `/mnt/app/bin/CarPlayProxy.orig` ONLY (`unsetenv("LD_PRELOAD")` runs immediately
 * in the constructor so child `system()` helpers such as `UpdateServer`, `hostapd`, `wpa_supplicant`, `insmod`
 * never inherit `LD_PRELOAD`).
 *
 * Repairs the 4 verified dual-screen truncation links in Masno HW3 V4.0.4_0913 (9 PLT hooks):
 *   Link 1 (`CFBinaryPlistV0CreateWithData` + `AirPlayReceiverServerPlatformCopyProperty` + `AirPlayCopyServerInfo`):
 *     Captures secondary `displays[1..N-1]` (`AltScreen` 640x384 / `viewAreas` 448x352..464x352) and `extendedFeatures`
 *     advertised by the vehicle head unit in `GET /info` (or optional `/mnt/UDISK/force_altscreen_info` bench flag),
 *     exposes sanitized `displays[0..1]` + `extendedFeatures`, and injects root `"enabledFeatures": ["altScreen", "viewAreas"]`
 *     into `AirPlayCopyServerInfo` (required by iOS `carEndpoint_checkCarPlayFeatureAcceptance` when `libAirPlay.so`
 *     advertises `sourceVersion="320.17.3"`, whereas wired Volvo `DipoClient.dll` uses legacy `280.33.12.2`).
 *   Link 2 (`AirPlayReceiverSessionSetup` + `AirPlayReceiverSessionTearDown`):
 *     Intercepts `streamType == 111` (`AltScreen`), allocates a heap-isolated relay context tagged with `inSession`
 *     (immune to late stale-session TEARDOWN races), derives iPhone stream keys (`PairingSessionDeriveKey`
 *     ChaCha20-Poly1305 or `AirPlay_DeriveAESKeySHA512ForScreen` AES-128-CTR), sends matching RTSP `SETUP`
 *     (`type=111`) to the vehicle over `usb0`, derives vehicle `AirPlayStreamKey/IV` AES-128-CTR keys from
 *     `sessionAesKey`, and relays decrypted H.264 AVCC frames (`opcode 0` re-encrypted + `opcode 1` `avcC` raw)
 *     with `SO_RCVBUF=512KiB` anti-starvation buffering and a mid-stream stall watchdog (proactive IDR poke +
 *     clean vehicle RTSP `TEARDOWN 111` fallback on dead stream).
 *   Link 3 (`iAP2LinkRunLoopCreateDevice` + `_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh` + `iAP2LinkQueueSendData`):
 *     Captures vehicle `0x1D01` `Parameter 29` (`RouteGuidanceDisplayComponent`) + `0x5200..0x5204` capability IDs,
 *     re-injects them into the rebuilt `0x1D01` sent to iPhone, and forwards `0x5200..0x5204` `RouteGuidance`
 *     messages bidirectionally (`Vehicle <-> iPhone`).
 *   Link 4 (`AirPlayReceiverSessionForceKeyFrame`):
 *     Stock `CarPlayProxy` (`_ProcessProxyRequestCommand@0x2c030`) intercepts vehicle `POST /command`
 *     `forceKeyFrame`, drops `displays[1].uuid`, and requests an IDR keyframe for `displays[0]` only.
 *     This hook additionally dispatches `{"type": "forceKeyFrame", "uuid": alt_uuid}` via
 *     `AirPlayReceiverSessionSendCommand` whenever `streamType=111` is active.
 *
 * Coupling Note: Stock unhooked Volvo Sensus IHU v3.2 (`DipoClient.dll`) advertises only 1 display (`748x480`)
 * and rejects `streamType=111`. Unless `/mnt/UDISK/force_altscreen_info` is explicitly placed on a USB drive for
 * bench testing, this bridge strictly activates dual-screen passthrough ONLY when the connected head unit itself
 * advertises `displays.count >= 2` (e.g., via vehicle-side OpenIHU / Lysview sideload memory hook).
 */

typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef short int16_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned long long uint64_t;
typedef long long int64_t;
#ifdef __SIZE_TYPE__
typedef __SIZE_TYPE__ size_t;
typedef __PTRDIFF_TYPE__ ssize_t;
typedef __UINTPTR_TYPE__ uintptr_t;
typedef __INTPTR_TYPE__ intptr_t;
#else
typedef unsigned int size_t;
typedef int ssize_t;
typedef unsigned int uintptr_t;
typedef int intptr_t;
#endif

#define NULL ((void *)0)
#define RTLD_DEFAULT ((void *)0)
#define RTLD_NEXT ((void *)-1)

/* CoreFoundation / CFLite constants verified from V4.0.4 libCoreUtils.so */
#define kCFStringEncodingUTF8 ((uint32_t)0x08000100U)
#define kNoErr 0
#define kUnsupportedErr (-6727)
#define kParamErr (-6705)
#define kTimeoutErr (-6722)

/* Linux ARMv7 socket / poll / fcntl constants */
#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define SO_SNDBUF 7
#define SO_RCVBUF 8
#define SO_SNDTIMEO 21
#define IPPROTO_TCP 6
#define IPPROTO_IPV6 41
#define IPV6_V6ONLY 26
#define TCP_NODELAY 1
#define SHUT_RDWR 2
#define MSG_DONTWAIT 0x0040
#define MSG_NOSIGNAL 0x4000
#define POLLIN 0x0001
#define POLLERR 0x0008
#define POLLHUP 0x0010
#define EINTR 4
#define F_OK 0

/* Fallback CarPlayProxy V4.0.4_0913 car IPv6 sockaddr_in6 buffer (VA 0x171C00, sin6_addr at +8);
 * primary lookup queries HTTPClientGetPeerAddress(*gAirPlayClient, ...) dynamically [待真机核实: 首次 SETUP 时序]. */
#define CARPLAYPROXY_CAR_SOCKADDR6_VA ((uintptr_t)0x00171C00U)

struct timeval_arm32 {
    long tv_sec;
    long tv_usec;
};

struct pollfd {
    int fd;
    short events;
    short revents;
};

struct iovec {
    void *iov_base;
    size_t iov_len;
};

struct sockaddr {
    uint16_t sa_family;
    char sa_data[14];
};

struct sockaddr_in {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
};

struct sockaddr_in6 {
    uint16_t sin6_family;
    uint16_t sin6_port;
    uint32_t sin6_flowinfo;
    uint8_t sin6_addr[16];
    uint32_t sin6_scope_id;
};

typedef uintptr_t pthread_t;
typedef struct {
    void *_opaque[10];
} bridge_mutex_t;

/* Sized generously above verified libCoreUtils.so context sizes (280B, 216B, 233B) */
typedef struct {
    uint64_t _align[40]; /* 320 bytes */
} aes_ctr_ctx_t;

typedef struct {
    uint64_t _align[32]; /* 256 bytes */
} sha512_ctx_t;

typedef struct {
    uint64_t _align[32]; /* 256 bytes */
} chacha_poly_ctx_t;

/* musl libc imports (DT_NEEDED: libc.so ONLY) */
extern void *dlsym(void *handle, const char *symbol);
extern int unsetenv(const char *name);
extern char *getenv(const char *name);
extern int access(const char *pathname, int mode);
extern int pthread_create(pthread_t *thread, const void *attr, void *(*start_routine)(void *), void *arg);
extern int pthread_join(pthread_t thread, void **retval);
extern int pthread_detach(pthread_t thread);
extern int pthread_mutex_lock(bridge_mutex_t *mutex);
extern int pthread_mutex_unlock(bridge_mutex_t *mutex);
extern int socket(int domain, int type, int protocol);
extern int bind(int sockfd, const struct sockaddr *addr, uint32_t addrlen);
extern int listen(int sockfd, int backlog);
extern int accept(int sockfd, struct sockaddr *addr, uint32_t *addrlen);
extern int connect(int sockfd, const struct sockaddr *addr, uint32_t addrlen);
extern int setsockopt(int sockfd, int level, int optname, const void *optval, uint32_t optlen);
extern int getsockname(int sockfd, struct sockaddr *addr, uint32_t *addrlen);
extern int shutdown(int sockfd, int how);
extern int close(int fd);
extern int pipe(int pipefd[2]);
extern int poll(struct pollfd *fds, unsigned long nfds, int timeout);
extern ssize_t read(int fd, void *buf, size_t count);
extern ssize_t write(int fd, const void *buf, size_t count);
extern ssize_t send(int sockfd, const void *buf, size_t len, int flags);
extern uint16_t htons(uint16_t hostshort);
extern uint16_t ntohs(uint16_t netshort);
extern unsigned int if_nametoindex(const char *ifname);
extern void *malloc(size_t size);
extern void *calloc(size_t nmemb, size_t size);
extern void free(void *ptr);
extern void *memcpy(void *dest, const void *src, size_t n);
extern void *memmove(void *dest, const void *src, size_t n);
extern void *memset(void *s, int c, size_t n);
extern int memcmp(const void *s1, const void *s2, size_t n);
extern size_t strlen(const char *s);
extern int strcmp(const char *s1, const char *s2);
extern int strncmp(const char *s1, const char *s2, size_t n);
extern int snprintf(char *str, size_t size, const char *format, ...);
extern void *fopen(const char *pathname, const char *mode);
extern int fclose(void *stream);
extern size_t fread(void *ptr, size_t size, size_t nmemb, void *stream);
extern size_t fwrite(const void *ptr, size_t size, size_t nmemb, void *stream);
extern int fflush(void *stream);
extern int *__errno_location(void);

typedef const void *CFTypeRef;
typedef const void *CFStringRef;
typedef void *CFMutableArrayRef;
typedef const void *CFArrayRef;
typedef void *CFMutableDictionaryRef;
typedef const void *CFDictionaryRef;

/* Dynamically resolved symbols from libCoreUtils.so / libAirPlay.so / libiAP2Link.so / CarPlayProxy */
static struct {
    /* Originals for our 9 PLT hooks (verified instruction-by-instruction against V4.0.4 rootfs ELFs) */
    CFTypeRef (*real_CFBinaryPlistV0CreateWithData)(const void *ptr, size_t len, int32_t *outErr);
    CFTypeRef (*real_AirPlayReceiverServerPlatformCopyProperty)(
        void *inServer, uint32_t inFlags, CFStringRef inProp, CFTypeRef inQualifier, int32_t *outErr);
    CFDictionaryRef (*real_AirPlayCopyServerInfo)(void *inSession, CFArrayRef inProperties, int32_t *outErr);
    int32_t (*real_AirPlayReceiverSessionSetup)(void *inSession, CFDictionaryRef inReq, CFDictionaryRef *outResp);
    int32_t (*real_AirPlayReceiverSessionTearDown)(
        void *inSession, CFDictionaryRef inReq, int32_t inReason, uint8_t *outDone);
    int32_t (*real_AirPlayReceiverSessionForceKeyFrame)(void *inSession, void *inCompletion, void *inContext);
    void *(*real_iAP2LinkRunLoopCreateDevice)(
        void *synParam, void *context, void *sendPacketCb, void *signalSendBuffCb,
        void *recvDataCb, void *connectedCb, void *sendDetectCb,
        int8_t bValidateSYN, uint8_t maxPacketSentAtOnce, uint8_t *linkRLBuffer);
    int32_t (*real_iAP2LinkDataReadyCommon)(void *link, uint8_t *data, uint32_t dataLen, uint8_t session);
    uint8_t (*real_iAP2LinkQueueSendData)(
        void *link, const uint8_t *payload, uint32_t payloadLen, uint8_t session, void *ctx, void *cb);
    int32_t (*AirPlayReceiverSessionSendCommand)(
        void *inSession, CFDictionaryRef inCommand, void *inCompletion, void *inContext);

    /* CoreFoundation / CFLite helpers */
    void *(*CFBinaryPlistV0Create)(CFTypeRef obj, size_t *outLen, int32_t *outErr);
    void (*CFRelease)(CFTypeRef obj);
    CFTypeRef (*CFRetain)(CFTypeRef obj);
    uint32_t (*CFGetTypeID)(CFTypeRef obj);
    uint32_t (*CFDictionaryGetTypeID)(void);
    uint32_t (*CFArrayGetTypeID)(void);
    uint32_t (*CFStringGetTypeID)(void);
    CFTypeRef (*CFPropertyListCreateDeepCopy)(const void *alloc, CFTypeRef plist, uint32_t mutability);
    CFStringRef (*CFStringCreateWithCString)(const void *alloc, const char *cStr, uint32_t encoding);
    /* Verified 4-arg prototype at libCoreUtils.so 0x30da4: (inStr, outUTF8, outStorage, outLen) -> OSStatus */
    int32_t (*CFStringGetOrCopyCStringUTF8)(
        CFStringRef inStr, const char **outUTF8, char **outStorage, size_t *outLen);
    int32_t (*CFArrayGetCount)(CFArrayRef arr);
    CFTypeRef (*CFArrayGetValueAtIndex)(CFArrayRef arr, int32_t idx);
    CFMutableArrayRef (*CFArrayCreateMutable)(const void *alloc, int32_t cap, const void *cb);
    CFMutableArrayRef (*CFArrayCreateMutableCopy)(const void *alloc, int32_t cap, CFArrayRef src);
    void (*CFArrayAppendValue)(CFMutableArrayRef arr, CFTypeRef val);
    int32_t (*CFArrayAppendCString)(CFMutableArrayRef arr, const char *cStr, size_t len);
    void (*CFArrayRemoveValueAtIndex)(CFMutableArrayRef arr, int32_t idx);
    CFTypeRef (*CFDictionaryGetValue)(CFDictionaryRef dict, CFTypeRef key);
    int64_t (*CFDictionaryGetInt64)(CFDictionaryRef dict, CFTypeRef key, int32_t *outErr);
    char *(*CFDictionaryGetCString)(CFDictionaryRef dict, CFTypeRef key, char *buf, size_t maxLen, int32_t *outErr);
    CFMutableDictionaryRef (*CFDictionaryCreateMutable)(
        const void *alloc, int32_t cap, const void *keyCb, const void *valCb);
    CFMutableDictionaryRef (*CFDictionaryCreateMutableCopy)(const void *alloc, int32_t cap, CFDictionaryRef src);
    void (*CFDictionarySetValue)(CFMutableDictionaryRef dict, CFTypeRef key, CFTypeRef val);
    int32_t (*CFDictionarySetInt64)(CFMutableDictionaryRef dict, CFTypeRef key, int64_t val);
    int32_t (*CFDictionarySetCString)(CFMutableDictionaryRef dict, CFTypeRef key, const char *cStr, size_t len);
    int32_t (*CFDictionarySetData)(CFMutableDictionaryRef dict, CFTypeRef key, const void *data, size_t len);
    const void *kCFLArrayCallBacksCFLTypes;
    const void *kCFLDictionaryKeyCallBacksCFLTypes;
    const void *kCFLDictionaryValueCallBacksCFLTypes;
    const void **kCFLBooleanTrue_ptr;

    /* Crypto & Pairing */
    int32_t (*PairingSessionDeriveKey)(
        void *session, const char *saltPtr, size_t saltLen,
        const char *infoPtr, size_t infoLen, size_t keyLen, uint8_t *outKey);
    void (*AirPlay_DeriveAESKeySHA512ForScreen)(
        const uint8_t *inKeyPtr, size_t inKeyLen, uint64_t connID, uint8_t *outKey16, uint8_t *outIV16);
    int32_t (*AES_CTR_Init)(aes_ctr_ctx_t *ctx, const uint8_t *key16, const uint8_t *iv16);
    int32_t (*AES_CTR_Update)(aes_ctr_ctx_t *ctx, const void *inPtr, size_t len, void *outPtr);
    void (*AES_CTR_Final)(aes_ctr_ctx_t *ctx);
    int32_t (*SHA512_Init_compat)(sha512_ctx_t *ctx);
    int32_t (*SHA512_Update_compat)(sha512_ctx_t *ctx, const void *inPtr, size_t len);
    int32_t (*SHA512_Final_compat)(uint8_t *outDigest64, sha512_ctx_t *ctx);
    void (*chacha20_poly1305_init_64x64)(chacha_poly_ctx_t *ctx, const uint8_t *key32, const uint8_t *nonce8);
    void (*chacha20_poly1305_add_aad)(chacha_poly_ctx_t *ctx, const void *aadPtr, size_t aadLen);
    size_t (*chacha20_poly1305_decrypt)(chacha_poly_ctx_t *ctx, const void *inPtr, size_t len, void *outPtr);
    size_t (*chacha20_poly1305_verify)(chacha_poly_ctx_t *ctx, void *outPtr, const uint8_t *tag16, int32_t *outErr);

    /* CarPlayProxy RTSP client, GCD serial queue & iAP2 helpers */
    int32_t (*CreateHTTPRequestMsgWithPList)(void **outMsg, const char *method, const char *url, CFDictionaryRef plist);
    int32_t (*HTTPClientSendMessage)(void *client, void *msg);
    int32_t (*HTTPClientGetPeerAddress)(void *client, void *outSockAddr, size_t maxLen, size_t *outLen);
    int32_t (*SocketSetQoS)(int inSock, int32_t inQoS);
    void (*dispatch_async_f)(void *inQueue, void *inContext, void (*inFunction)(void *));
    const char *(*GetRtspURL)(void);
    void **gAirPlayClient_ptr;
    void **gAirPlayQueue_ptr;
    uint8_t *sessionAesKey_ptr;
    uint8_t *gProxyInfos_ptr;
    uint8_t *gPeerAddr_ptr;
    void *iap2_dev_recv_data;
    int (*MLOGD)(const char *tag, const char *fmt, ...);
    /* Verified at CarPlayProxy 0x31f68: (data, uint32_t len, int32_t session_type) -> void */
    void (*iap2_send_message_to_proxy_usb)(const uint8_t *data, uint32_t len, int32_t session_type);
} g_sym;

static int g_is_carplay_proxy = 0;
static int g_syms_ready = 0;
static bridge_mutex_t g_state_lock;
static bridge_mutex_t g_lifecycle_lock;
static bridge_mutex_t g_relay_lock;
static bridge_mutex_t g_log_lock;
static size_t g_bridge_log_bytes = 0;
#define ALTSCREEN_MAX_LOG_BYTES 65536U

/* Link 1 state: captured vehicle secondary display descriptors & adaptive 3-tier wireless /info guard
 * Default fallback UUID intentionally differs from Volvo displays[0] UUID (e5f7a68d-...-150b) */
static CFArrayRef g_car_displays = NULL;
static CFArrayRef g_car_ext_features = NULL;
static char g_car_alt_uuid[96] = "b8000000-5056-4d41-8000-0000000000b8";
static int g_has_dual_displays = 0;
static int g_car_alt_has_view_areas = 0;
static int g_wireless_info_tier = 0;             /* 0=canonical 320+ dual-screen, 1=pure stock single-screen (Attempt 2) */
static int g_wireless_info_tier_proven = 0;      /* latched to 1 once Phase 2 SETUP(streams) arrives */
static int g_wireless_info_awaiting_streams = 0; /* 1 between GET /info(displays) and SETUP(streams)/TEARDOWN */
static uint32_t g_last_dumped_car_info_hash = 0;
static uint32_t g_last_dumped_wireless_displays_hash = 0;
static uint32_t g_last_dumped_wireless_info_t0_hash = 0;
static uint32_t g_last_dumped_wireless_info_t1_hash = 0;

/* Link 2 state: heap-isolated per-session streamType=111 relay context
 * Note: libAirPlay.so sets [server+0x74] timeoutDataSecs = 6s (iOS sends ~2s opcode=5 keepalives when VFR map
 * is static at traffic lights); 2500ms quantum => 2.5s IDR poke & 7.5s (>6.0s) dead-stream teardown. */
#ifndef ALTSCREEN_DEFAULT_STALL_QUANTUM_MS
#define ALTSCREEN_DEFAULT_STALL_QUANTUM_MS 2500
#endif
#ifndef ALTSCREEN_MAX_IDLE_QUANTA
#define ALTSCREEN_MAX_IDLE_QUANTA 3
#endif
#define ALTSCREEN_SOCKET_QOS_VIDEO 12
#define ALTSCREEN_STREAM_SOCKBUF_BYTES 262144
#define ALTSCREEN_INITIAL_FRAME_PAYLOAD_CAP 131072U

/* Tactical compact-cluster UX defaults for Volvo S90 12.3" DIM dual-dial safe window (448x352):
 *   1. Hides redundant bottom ETA bar (`showETA=no`, already shown on 748x856 center screen) and removes
 *      `maneuverLayout=topAligned` vertical squeeze so ~28% more street/lane geometry is visible ahead;
 *   2. Registers an Apple MFi Consumer Control virtual HID (`0x0C`: `0x022D AC Zoom In` / `0x022E AC Zoom Out`)
 *      bound to `displays[1].uuid` and automatically sends 2 `Zoom In` steps after streamType=111 IDR lock. */
#define ALTSCREEN_TACTICAL_CLUSTER_URL "maps:/car/instrumentcluster?showETA=no&showSpeedLimit=no&showCompass=no"
#define ALTSCREEN_BARE_MAP_CLUSTER_URL "maps:/car/instrumentcluster/map"
#define ALTSCREEN_CLUSTER_ZOOM_HID_UUID "b8000000-5056-4d41-8000-0000000000c1"
#define ALTSCREEN_DEFAULT_CLUSTER_ZOOM_STEPS 2
#define ALTSCREEN_MAX_CLUSTER_ZOOM_STEPS 6

/* S90TBT1 168-byte binary sideband datagram (Box -> Vehicle IHU S90DimAltScreen over usb0 UDP :55204) */
#define S90_TBT1_MAGIC 0x31544254U
#define S90_TBT1_VERSION 1U
#define S90_TBT1_UDP_PORT 55204U
#define S90_TBT1_MAX_LANES 8U

#define S90_LANE_ARROW_STRAIGHT     0x01U
#define S90_LANE_ARROW_LEFT         0x02U
#define S90_LANE_ARROW_RIGHT        0x04U
#define S90_LANE_ARROW_SLIGHT_LEFT  0x08U
#define S90_LANE_ARROW_SLIGHT_RIGHT 0x10U
#define S90_LANE_ARROW_UTURN        0x20U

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
    uint32_t step_initial_dist_m; /* Initial step distance for 100%->0% countdown progress bar */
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
} s90_tbt1_packet_t;

typedef struct {
    uint64_t generation;
    void *session;
    int listen_fd;
    int car_fd;
    int stop_pipe_rd;
    int stop_pipe_wr;
    int sink_only_mode;
    int use_chacha;
    int stall_quantum_ms;
    int max_idle_quanta;
    int stalled_abort;
    int closing;
    int watchdog_sent_teardown;
    int seen_idr;
    int zoom_target_steps;
    int zoom_sent_steps;
    uint32_t post_idr_video_frames;
    uint8_t iphone_chacha_key[32];
    uint64_t iphone_chacha_nonce;
    aes_ctr_ctx_t iphone_aes;
    aes_ctr_ctx_t car_aes;
    uint64_t car_conn_id;
    char alt_uuid[96];
    uint32_t relayed_frames;
    uint32_t auth_drops;
    uint32_t keyframe_pokes;
    pthread_t thread;
    int thread_running;
} altscreen_relay_t;

static altscreen_relay_t *g_active_relay = NULL;
static uint64_t g_relay_generation = 0;
static uint32_t g_watchdog_teardowns = 0;

/* Link 3 state: iAP2 0x1D01 RouteGuidance passthrough
 * Verified at CarPlayProxy iap2_dev_recv_data@0x339dc..0x33a20: returns uint8_t (mov r0, #1) */
typedef uint8_t (*iap2_car_recv_cb_t)(void *link, uint8_t *data, uint32_t dataLen, uint8_t session);
static iap2_car_recv_cb_t g_orig_car_iap2_recv = NULL;
static void *g_car_iap2_link = NULL;
static void *g_iphone_iap2_link = NULL;
static uint8_t g_iphone_ctrl_session = 0;
static int g_iphone_iap2_identified = 0;
static uint8_t g_cached_car_5200_pkt[512];
static uint32_t g_cached_car_5200_len = 0;
static uint32_t g_car_520x_fwd_count = 0;
static uint8_t g_car_param29_tlvs[1024];
static uint32_t g_car_param29_len = 0;
static uint32_t g_car_rg_sent_mask = 0; /* Bit (m - 0x5200) for m in 0x5200..0x5204 in Car Param 6 */
static uint32_t g_car_rg_recv_mask = 0; /* Bit (m - 0x5200) for m in 0x5200..0x5204 in Car Param 7 */
static int g_car_has_route_guidance = 0;

/* Active Box-Originated iAP2 RouteGuidance (0x001E + 0x5200..0x5204) & Instant 0x1D03 Rollback Shield */
static int g_box_originated_rgi = 0;
static int g_iap2_rgi_fallback_tier = 0; /* 0=full 0x001E+lanes, 1=minimal 0x001E, 2=100% stock 0x1D01 */
static uint8_t g_cached_stock_wifi_1d01_pkt[1024];
static uint32_t g_cached_stock_wifi_1d01_len = 0;
static uint8_t g_cached_stock_wifi_1d01_session = 0;
static uint16_t g_last_maneuver_index = 0xFFFFU;
static char g_last_tbt_source_app[24] = "";
static s90_tbt1_packet_t g_tbt_pkt;
static uint32_t g_tbt_udp_pushed = 0;

/* Car USB iAP2 multi-chunk reassembly state (0x40 0x40 <u16_be len> <u16_be msg_id>), bound to control session */
static uint8_t g_car_reasm_buf[8192];
static uint32_t g_car_reasm_expected = 0;
static uint32_t g_car_reasm_have = 0;
static uint8_t g_car_reasm_session = 0;

static void bridge_log(const char *msg) {
    if (!msg) {
        return;
    }
    if (g_sym.MLOGD) {
        (void)g_sym.MLOGD("AltBridge", "%s", msg);
    }
    size_t mlen = strlen(msg);
    pthread_mutex_lock(&g_log_lock);
    const char *fmode = "ab";
    /* Cap /tmp/altscreen_bridge.log at 64 KiB via in-place O_TRUNC ("wb") so /tmp tmpfs RAM
     * stays bounded over multi-day drives while preserving /tmp/boxupdate/altscreen_bridge.txt hardlink */
    if (g_bridge_log_bytes + mlen + 1U > ALTSCREEN_MAX_LOG_BYTES) {
        fmode = "wb";
        g_bridge_log_bytes = 0;
    }
    void *fp = fopen("/tmp/altscreen_bridge.log", fmode);
    if (fp) {
        fwrite(msg, 1, mlen, fp);
        fwrite("\n", 1, 1, fp);
        fflush(fp);
        fclose(fp);
        g_bridge_log_bytes += mlen + 1U;
    }
    pthread_mutex_unlock(&g_log_lock);
}

static int force_altscreen_enabled(void) {
    return (access("/mnt/UDISK/force_altscreen_info", F_OK) == 0 ||
            access("/tmp/force_altscreen_info", F_OK) == 0);
}

static int force_sink_enabled(void) {
    return (access("/mnt/UDISK/force_altscreen_sink", F_OK) == 0 ||
            access("/tmp/force_altscreen_sink", F_OK) == 0);
}

static size_t read_small_text_config(
    const char *udisk_path,
    const char *tmp_path,
    char *out_buf,
    size_t out_cap
) {
    if (!out_buf || out_cap < 2U) {
        return 0;
    }
    out_buf[0] = '\0';
    const char *paths[2] = {tmp_path, udisk_path};
    for (int i = 0; i < 2; i++) {
        if (!paths[i]) continue;
        void *fp = fopen(paths[i], "rb");
        if (!fp) continue;
        size_t n = fread(out_buf, 1U, out_cap - 1U, fp);
        fclose(fp);
        out_buf[n] = '\0';
        while (n > 0U && (out_buf[n - 1U] == '\r' || out_buf[n - 1U] == '\n' ||
                          out_buf[n - 1U] == ' ' || out_buf[n - 1U] == '\t')) {
            out_buf[--n] = '\0';
        }
        if (n > 0U) {
            return n;
        }
    }
    return 0;
}

static void resolve_effective_cluster_initial_url(const char *car_url, char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0U) {
        return;
    }
    out_buf[0] = '\0';
    char custom_url[160];
    if (read_small_text_config(
            "/mnt/UDISK/cluster_initial_url.txt",
            "/tmp/cluster_initial_url.txt",
            custom_url,
            sizeof(custom_url)) >= 6U &&
        strncmp(custom_url, "maps:/", 6U) == 0) {
        snprintf(out_buf, out_cap, "%s", custom_url);
        return;
    }
    if (access("/mnt/UDISK/cluster_url_bare_map", F_OK) == 0 ||
        access("/tmp/cluster_url_bare_map", F_OK) == 0) {
        snprintf(out_buf, out_cap, "%s", ALTSCREEN_BARE_MAP_CLUSTER_URL);
        return;
    }
    if (access("/mnt/UDISK/keep_car_cluster_url", F_OK) == 0 ||
        access("/tmp/keep_car_cluster_url", F_OK) == 0) {
        if (car_url && car_url[0] != '\0') {
            snprintf(out_buf, out_cap, "%s", car_url);
            return;
        }
    }
    /* Auto-negotiation with upgraded S90DimAltScreen v1.1+ Micro-HUD renderer:
     * When the vehicle head unit already requests bare `/map` (`maps:/car/instrumentcluster/map`),
     * preserve `/map` so Apple Maps renders a 100% borderless 3D map under the vehicle's S90TBT1
     * translucent lane/countdown Micro-HUD top ribbon. Legacy Lysview (`?showETA=yes...`) continues
     * getting `ALTSCREEN_TACTICAL_CLUSTER_URL` (`?showETA=no...`) so its top turn card stays visible. */
    if (car_url && strcmp(car_url, ALTSCREEN_BARE_MAP_CLUSTER_URL) == 0) {
        snprintf(out_buf, out_cap, "%s", ALTSCREEN_BARE_MAP_CLUSTER_URL);
        return;
    }
    snprintf(out_buf, out_cap, "%s", ALTSCREEN_TACTICAL_CLUSTER_URL);
}

static int iap2_rgi_disabled(void) {
    return (access("/mnt/UDISK/disable_iap2_rgi", F_OK) == 0 ||
            access("/tmp/disable_iap2_rgi", F_OK) == 0);
}

static int cluster_zoom_target_steps(void) {
    if (access("/mnt/UDISK/disable_cluster_zoom", F_OK) == 0 ||
        access("/tmp/disable_cluster_zoom", F_OK) == 0) {
        return 0;
    }
    char step_buf[16];
    if (read_small_text_config(
            "/mnt/UDISK/cluster_zoom_steps.txt",
            "/tmp/cluster_zoom_steps.txt",
            step_buf,
            sizeof(step_buf)) >= 1U) {
        char c = step_buf[0];
        if (c >= '0' && c <= ('0' + ALTSCREEN_MAX_CLUSTER_ZOOM_STEPS)) {
            return (int)(c - '0');
        }
    }
    return ALTSCREEN_DEFAULT_CLUSTER_ZOOM_STEPS;
}

static void resolve_symbols_once(void) {
    if (g_syms_ready) {
        return;
    }
    g_sym.real_CFBinaryPlistV0CreateWithData = dlsym(RTLD_NEXT, "CFBinaryPlistV0CreateWithData");
    g_sym.real_AirPlayReceiverServerPlatformCopyProperty =
        dlsym(RTLD_NEXT, "AirPlayReceiverServerPlatformCopyProperty");
    g_sym.real_AirPlayCopyServerInfo = dlsym(RTLD_NEXT, "AirPlayCopyServerInfo");
    g_sym.real_AirPlayReceiverSessionSetup = dlsym(RTLD_NEXT, "AirPlayReceiverSessionSetup");
    g_sym.real_AirPlayReceiverSessionTearDown = dlsym(RTLD_NEXT, "AirPlayReceiverSessionTearDown");
    g_sym.real_AirPlayReceiverSessionForceKeyFrame = dlsym(RTLD_NEXT, "AirPlayReceiverSessionForceKeyFrame");
    g_sym.real_iAP2LinkRunLoopCreateDevice = dlsym(RTLD_NEXT, "iAP2LinkRunLoopCreateDevice");
    g_sym.real_iAP2LinkDataReadyCommon = dlsym(RTLD_NEXT, "_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh");
    g_sym.real_iAP2LinkQueueSendData = dlsym(RTLD_NEXT, "iAP2LinkQueueSendData");
    g_sym.AirPlayReceiverSessionSendCommand = dlsym(RTLD_DEFAULT, "AirPlayReceiverSessionSendCommand");

    g_sym.CFBinaryPlistV0Create = dlsym(RTLD_DEFAULT, "CFBinaryPlistV0Create");
    g_sym.CFRelease = dlsym(RTLD_DEFAULT, "CFRelease");
    g_sym.CFRetain = dlsym(RTLD_DEFAULT, "CFRetain");
    g_sym.CFGetTypeID = dlsym(RTLD_DEFAULT, "CFGetTypeID");
    g_sym.CFDictionaryGetTypeID = dlsym(RTLD_DEFAULT, "CFDictionaryGetTypeID");
    g_sym.CFArrayGetTypeID = dlsym(RTLD_DEFAULT, "CFArrayGetTypeID");
    g_sym.CFStringGetTypeID = dlsym(RTLD_DEFAULT, "CFStringGetTypeID");
    g_sym.CFPropertyListCreateDeepCopy = dlsym(RTLD_DEFAULT, "CFPropertyListCreateDeepCopy");
    g_sym.CFStringCreateWithCString = dlsym(RTLD_DEFAULT, "CFStringCreateWithCString");
    g_sym.CFStringGetOrCopyCStringUTF8 = dlsym(RTLD_DEFAULT, "CFStringGetOrCopyCStringUTF8");
    g_sym.CFArrayGetCount = dlsym(RTLD_DEFAULT, "CFArrayGetCount");
    g_sym.CFArrayGetValueAtIndex = dlsym(RTLD_DEFAULT, "CFArrayGetValueAtIndex");
    g_sym.CFArrayCreateMutable = dlsym(RTLD_DEFAULT, "CFArrayCreateMutable");
    g_sym.CFArrayCreateMutableCopy = dlsym(RTLD_DEFAULT, "CFArrayCreateMutableCopy");
    g_sym.CFArrayAppendValue = dlsym(RTLD_DEFAULT, "CFArrayAppendValue");
    g_sym.CFArrayAppendCString = dlsym(RTLD_DEFAULT, "CFArrayAppendCString");
    g_sym.CFArrayRemoveValueAtIndex = dlsym(RTLD_DEFAULT, "CFArrayRemoveValueAtIndex");
    g_sym.CFDictionaryGetValue = dlsym(RTLD_DEFAULT, "CFDictionaryGetValue");
    g_sym.CFDictionaryGetInt64 = dlsym(RTLD_DEFAULT, "CFDictionaryGetInt64");
    g_sym.CFDictionaryGetCString = dlsym(RTLD_DEFAULT, "CFDictionaryGetCString");
    g_sym.CFDictionaryCreateMutable = dlsym(RTLD_DEFAULT, "CFDictionaryCreateMutable");
    g_sym.CFDictionaryCreateMutableCopy = dlsym(RTLD_DEFAULT, "CFDictionaryCreateMutableCopy");
    g_sym.CFDictionarySetValue = dlsym(RTLD_DEFAULT, "CFDictionarySetValue");
    g_sym.CFDictionarySetInt64 = dlsym(RTLD_DEFAULT, "CFDictionarySetInt64");
    g_sym.CFDictionarySetCString = dlsym(RTLD_DEFAULT, "CFDictionarySetCString");
    g_sym.CFDictionarySetData = dlsym(RTLD_DEFAULT, "CFDictionarySetData");
    g_sym.kCFLArrayCallBacksCFLTypes = dlsym(RTLD_DEFAULT, "kCFLArrayCallBacksCFLTypes");
    g_sym.kCFLDictionaryKeyCallBacksCFLTypes = dlsym(RTLD_DEFAULT, "kCFLDictionaryKeyCallBacksCFLTypes");
    g_sym.kCFLDictionaryValueCallBacksCFLTypes = dlsym(RTLD_DEFAULT, "kCFLDictionaryValueCallBacksCFLTypes");
    g_sym.kCFLBooleanTrue_ptr = (const void **)dlsym(RTLD_DEFAULT, "kCFLBooleanTrue");

    g_sym.PairingSessionDeriveKey = dlsym(RTLD_DEFAULT, "PairingSessionDeriveKey");
    g_sym.AirPlay_DeriveAESKeySHA512ForScreen = dlsym(RTLD_DEFAULT, "AirPlay_DeriveAESKeySHA512ForScreen");
    g_sym.AES_CTR_Init = dlsym(RTLD_DEFAULT, "AES_CTR_Init");
    g_sym.AES_CTR_Update = dlsym(RTLD_DEFAULT, "AES_CTR_Update");
    g_sym.AES_CTR_Final = dlsym(RTLD_DEFAULT, "AES_CTR_Final");
    g_sym.SHA512_Init_compat = dlsym(RTLD_DEFAULT, "SHA512_Init_compat");
    g_sym.SHA512_Update_compat = dlsym(RTLD_DEFAULT, "SHA512_Update_compat");
    g_sym.SHA512_Final_compat = dlsym(RTLD_DEFAULT, "SHA512_Final_compat");
    g_sym.chacha20_poly1305_init_64x64 = dlsym(RTLD_DEFAULT, "chacha20_poly1305_init_64x64");
    g_sym.chacha20_poly1305_add_aad = dlsym(RTLD_DEFAULT, "chacha20_poly1305_add_aad");
    g_sym.chacha20_poly1305_decrypt = dlsym(RTLD_DEFAULT, "chacha20_poly1305_decrypt");
    g_sym.chacha20_poly1305_verify = dlsym(RTLD_DEFAULT, "chacha20_poly1305_verify");

    g_sym.CreateHTTPRequestMsgWithPList = dlsym(RTLD_DEFAULT, "CreateHTTPRequestMsgWithPList");
    g_sym.HTTPClientSendMessage = dlsym(RTLD_DEFAULT, "HTTPClientSendMessage");
    g_sym.HTTPClientGetPeerAddress = dlsym(RTLD_DEFAULT, "HTTPClientGetPeerAddress");
    g_sym.SocketSetQoS = dlsym(RTLD_DEFAULT, "SocketSetQoS");
    g_sym.dispatch_async_f = dlsym(RTLD_DEFAULT, "dispatch_async_f");
    g_sym.GetRtspURL = dlsym(RTLD_DEFAULT, "GetRtspURL");
    g_sym.gAirPlayClient_ptr = (void **)dlsym(RTLD_DEFAULT, "gAirPlayClient");
    g_sym.gAirPlayQueue_ptr = (void **)dlsym(RTLD_DEFAULT, "gAirPlayQueue");
    g_sym.sessionAesKey_ptr = (uint8_t *)dlsym(RTLD_DEFAULT, "sessionAesKey");
    g_sym.gProxyInfos_ptr = (uint8_t *)dlsym(RTLD_DEFAULT, "gProxyInfos");
    g_sym.gPeerAddr_ptr = (uint8_t *)dlsym(RTLD_DEFAULT, "gPeerAddr");
    g_sym.iap2_dev_recv_data = dlsym(RTLD_DEFAULT, "iap2_dev_recv_data");
    g_sym.MLOGD = dlsym(RTLD_DEFAULT, "MLOGD");
    g_sym.iap2_send_message_to_proxy_usb = dlsym(RTLD_DEFAULT, "iap2_send_message_to_proxy_usb");

    g_syms_ready = 1;
}

__attribute__((constructor))
static void altscreen_bridge_ctor(void) {
    /* Detect CarPlayProxy by checking its unique exported global `gProxyInfos` */
    if (dlsym(RTLD_DEFAULT, "gProxyInfos") != NULL) {
        g_is_carplay_proxy = 1;
    }
    /* CRITICAL: Strip LD_PRELOAD immediately so child system() commands never inherit us */
    unsetenv("LD_PRELOAD");
    if (g_is_carplay_proxy) {
        resolve_symbols_once();
        bridge_log("[init] libaltscreen_bridge.so attached to CarPlayProxy; LD_PRELOAD scrubbed for children");
    }
}

static CFStringRef make_cfstr(const char *s) {
    if (!g_sym.CFStringCreateWithCString || !s) {
        return NULL;
    }
    return g_sym.CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}

static CFTypeRef dict_get_cstr_key(CFDictionaryRef dict, const char *key_cstr) {
    if (!dict || !g_sym.CFDictionaryGetValue) {
        return NULL;
    }
    CFStringRef k = make_cfstr(key_cstr);
    if (!k) {
        return NULL;
    }
    CFTypeRef v = g_sym.CFDictionaryGetValue(dict, k);
    if (g_sym.CFRelease) {
        g_sym.CFRelease(k);
    }
    return v;
}

static int64_t dict_get_i64_cstr_key(CFDictionaryRef dict, const char *key_cstr, int32_t *outErr) {
    if (!dict || !g_sym.CFDictionaryGetInt64) {
        if (outErr) {
            *outErr = kParamErr;
        }
        return 0;
    }
    CFStringRef k = make_cfstr(key_cstr);
    if (!k) {
        if (outErr) {
            *outErr = kParamErr;
        }
        return 0;
    }
    int32_t local_err = 0;
    int64_t val = g_sym.CFDictionaryGetInt64(dict, k, &local_err);
    if (local_err != 0 && g_sym.CFDictionaryGetValue) {
        CFTypeRef raw_v = g_sym.CFDictionaryGetValue(dict, k);
        if (raw_v != NULL && g_sym.kCFLBooleanTrue_ptr != NULL && *g_sym.kCFLBooleanTrue_ptr != NULL &&
            raw_v == *g_sym.kCFLBooleanTrue_ptr) {
            val = 1;
            local_err = 0;
        }
    }
    if (outErr) {
        *outErr = local_err;
    }
    if (g_sym.CFRelease) {
        g_sym.CFRelease(k);
    }
    return val;
}

static void dict_set_i64_cstr_key(CFMutableDictionaryRef dict, const char *key_cstr, int64_t val) {
    if (!dict || !g_sym.CFDictionarySetInt64) {
        return;
    }
    CFStringRef k = make_cfstr(key_cstr);
    if (!k) {
        return;
    }
    g_sym.CFDictionarySetInt64(dict, k, val);
    if (g_sym.CFRelease) {
        g_sym.CFRelease(k);
    }
}

static void dict_set_str_cstr_key(CFMutableDictionaryRef dict, const char *key_cstr, const char *val_cstr) {
    if (!dict || !g_sym.CFDictionarySetCString || !val_cstr) {
        return;
    }
    CFStringRef k = make_cfstr(key_cstr);
    if (!k) {
        return;
    }
    g_sym.CFDictionarySetCString(dict, k, val_cstr, (size_t)-1);
    if (g_sym.CFRelease) {
        g_sym.CFRelease(k);
    }
}

static void dict_set_val_cstr_key(CFMutableDictionaryRef dict, const char *key_cstr, CFTypeRef val) {
    if (!dict || !g_sym.CFDictionarySetValue || !val) {
        return;
    }
    CFStringRef k = make_cfstr(key_cstr);
    if (!k) {
        return;
    }
    g_sym.CFDictionarySetValue(dict, k, val);
    if (g_sym.CFRelease) {
        g_sym.CFRelease(k);
    }
}

static void dict_set_data_cstr_key(CFMutableDictionaryRef dict, const char *key_cstr, const void *data, size_t len) {
    if (!dict || !g_sym.CFDictionarySetData || !data || len == 0U) {
        return;
    }
    CFStringRef k = make_cfstr(key_cstr);
    if (!k) {
        return;
    }
    (void)g_sym.CFDictionarySetData(dict, k, data, len);
    if (g_sym.CFRelease) {
        g_sym.CFRelease(k);
    }
}

/* Exact Apple MFi / libAirPlaySupport.so@0x2894 1-byte Consumer Control HID report descriptor:
 *   report = 0x00 -> key released (Unassigned 0x0000)
 *   report = 0x01 -> AC Zoom In   (Consumer 0x022D -> CPInstrumentClusterControllerDidZoomIn)
 *   report = 0x02 -> AC Zoom Out  (Consumer 0x022E -> CPInstrumentClusterControllerDidZoomOut) */
static const uint8_t kClusterZoomHidDescriptor[] = {
    0x05, 0x0C,       /* Usage Page (Consumer = 0x0C) */
    0x09, 0x01,       /* Usage (Consumer Control = 0x01) */
    0xA1, 0x01,       /* Collection (Application) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x02,       /*   Logical Maximum (2) */
    0x05, 0x0C,       /*   Usage Page (Consumer = 0x0C) */
    0x0A, 0x00, 0x00, /*   Usage (Unassigned = 0x0000) -> 0 (Release) */
    0x0A, 0x2D, 0x02, /*   Usage (AC Zoom In = 0x022D) -> 1 (Zoom In) */
    0x0A, 0x2E, 0x02, /*   Usage (AC Zoom Out = 0x022E)-> 2 (Zoom Out) */
    0x75, 0x08,       /*   Report Size (8) */
    0x95, 0x01,       /*   Report Count (1) */
    0x81, 0x00,       /*   Input (Data, Array, Abs) */
    0xC0              /* End Collection */
};

static CFMutableDictionaryRef build_cluster_zoom_hid_dict(const char *display_uuid) {
    if (!display_uuid || display_uuid[0] == '\0' ||
        !g_sym.CFDictionaryCreateMutable || !g_sym.CFDictionarySetData) {
        return NULL;
    }
    CFMutableDictionaryRef hid = g_sym.CFDictionaryCreateMutable(
        NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
    if (!hid) {
        return NULL;
    }
    dict_set_str_cstr_key(hid, "uuid", ALTSCREEN_CLUSTER_ZOOM_HID_UUID);
    dict_set_str_cstr_key(hid, "displayUUID", display_uuid);
    dict_set_str_cstr_key(hid, "name", "Cluster Zoom Control");
    dict_set_i64_cstr_key(hid, "hidVendorID", 1747);   /* 0x06D3 Mitsubishi/Volvo IHU */
    dict_set_i64_cstr_key(hid, "hidProductID", 24609); /* 0x6021 Cluster Zoom Virtual HID */
    dict_set_i64_cstr_key(hid, "hidCountryCode", 0);
    dict_set_data_cstr_key(hid, "hidDescriptor", kClusterZoomHidDescriptor, sizeof(kClusterZoomHidDescriptor));
    return hid;
}

static int cfstr_equals(CFStringRef s, const char *target) {
    if (!s || !target || !g_sym.CFStringGetOrCopyCStringUTF8) {
        return 0;
    }
    if (g_sym.CFGetTypeID && g_sym.CFStringGetTypeID &&
        g_sym.CFGetTypeID(s) != g_sym.CFStringGetTypeID()) {
        return 0;
    }
    const char *utf8 = NULL;
    char *storage = NULL;
    int eq = 0;
    if (g_sym.CFStringGetOrCopyCStringUTF8(s, &utf8, &storage, NULL) == 0 && utf8 != NULL) {
        eq = (strcmp(utf8, target) == 0);
    }
    if (storage != NULL) {
        free(storage);
    }
    return eq;
}

static int cfarray_contains_cstr(CFArrayRef arr, const char *target) {
    if (!arr || !target || !g_sym.CFArrayGetCount || !g_sym.CFArrayGetValueAtIndex) {
        return 0;
    }
    int32_t n = g_sym.CFArrayGetCount(arr);
    for (int32_t i = 0; i < n; i++) {
        CFTypeRef item = g_sym.CFArrayGetValueAtIndex(arr, i);
        if (item && cfstr_equals((CFStringRef)item, target)) {
            return 1;
        }
    }
    return 0;
}

static void cfarray_append_unique_cstr(CFMutableArrayRef arr, const char *val_cstr) {
    if (!arr || !val_cstr || cfarray_contains_cstr(arr, val_cstr)) {
        return;
    }
    if (g_sym.CFArrayAppendCString) {
        (void)g_sym.CFArrayAppendCString(arr, val_cstr, (size_t)-1);
    } else if (g_sym.CFArrayAppendValue) {
        CFStringRef cs = make_cfstr(val_cstr);
        if (cs) {
            g_sym.CFArrayAppendValue(arr, cs);
            if (g_sym.CFRelease) {
                g_sym.CFRelease(cs);
            }
        }
    }
}

/* Required by iOS APEndpointCarPlay (carEndpoint_checkCarPlayFeatureAcceptance) when sourceVersion >= 320
 * (`libAirPlay.so` is "320.17.3" with 0 built-in "enabledFeatures" strings):
 * Both root `GET /info` AND root `*outResp` of EVERY `AirPlayReceiverSessionSetup` response MUST declare
 * `"enabledFeatures": ["altScreen", "viewAreas"]` (or `["altScreen"]` when `viewAreas` is absent). */
static void merge_enabled_features_into_dict(CFMutableDictionaryRef dict, int want_va) {
    if (!dict || !g_sym.CFArrayCreateMutable) {
        return;
    }
    CFMutableArrayRef ef = NULL;
    CFArrayRef existing = (CFArrayRef)dict_get_cstr_key(dict, "enabledFeatures");
    if (existing != NULL && g_sym.CFArrayCreateMutableCopy &&
        (!g_sym.CFGetTypeID || !g_sym.CFArrayGetTypeID ||
         g_sym.CFGetTypeID(existing) == g_sym.CFArrayGetTypeID())) {
        ef = g_sym.CFArrayCreateMutableCopy(NULL, 0, existing);
    } else {
        ef = g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
    }
    if (!ef) {
        return;
    }
    cfarray_append_unique_cstr(ef, "altScreen");
    if (want_va) {
        cfarray_append_unique_cstr(ef, "viewAreas");
    }
    dict_set_val_cstr_key(dict, "enabledFeatures", ef);
    if (g_sym.CFRelease) {
        g_sym.CFRelease(ef);
    }
}

static int dict_extract_cstr_key(CFDictionaryRef dict, const char *key_cstr, char *out_buf, size_t max_len) {
    if (!out_buf || max_len == 0) {
        return 0;
    }
    out_buf[0] = '\0';
    if (!dict || !key_cstr || !g_sym.CFDictionaryGetCString) {
        return 0;
    }
    if (g_sym.CFGetTypeID && g_sym.CFDictionaryGetTypeID &&
        g_sym.CFGetTypeID(dict) != g_sym.CFDictionaryGetTypeID()) {
        return 0;
    }
    CFStringRef k = make_cfstr(key_cstr);
    if (!k) {
        return 0;
    }
    int32_t err = 0;
    g_sym.CFDictionaryGetCString(dict, k, out_buf, max_len, &err);
    if (g_sym.CFRelease) {
        g_sym.CFRelease(k);
    }
    return (err == 0 && out_buf[0] != '\0') ? 1 : 0;
}

static int dict_extract_uuid_cstr(CFDictionaryRef dict, char *out_buf, size_t max_len) {
    return dict_extract_cstr_key(dict, "uuid", out_buf, max_len);
}

static CFMutableDictionaryRef build_safe_area_rect_dict(int64_t x, int64_t y, int64_t w, int64_t h) {
    if (!g_sym.CFDictionaryCreateMutable) {
        return NULL;
    }
    CFMutableDictionaryRef sa = g_sym.CFDictionaryCreateMutable(
        NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
    if (!sa) {
        return NULL;
    }
    dict_set_i64_cstr_key(sa, "originXPixels", x);
    dict_set_i64_cstr_key(sa, "originYPixels", y);
    dict_set_i64_cstr_key(sa, "widthPixels", w);
    dict_set_i64_cstr_key(sa, "heightPixels", h);
    return sa;
}

/* Rebuild viewAreas array with strict Apple CarPlay CARScreenViewArea schema:
 *   -Verified against real-car Volvo S90 `car_info_last.bplist`, DiPlay/ChairPlay `AirPlayInfoPlist.kt`,
 *    and mib2q-carplay `libaltscreen111_gen2.c`: CARScreenViewArea items MUST NOT carry a `"uuid"` key;
 *    only `{originXPixels, originYPixels, widthPixels, heightPixels, [statusBarEdge], safeArea}` are valid.
 *   - Always emits a 4-key CFDictionary `safeArea` `{originXPixels, originYPixels, widthPixels, heightPixels}`
 *     (normalizing stray CFBoolean(true) or missing safeArea cleanly). */
static CFMutableArrayRef sanitize_view_areas_array(
    CFArrayRef src_va,
    int64_t disp_w,
    int64_t disp_h
) {
    if (!src_va || !g_sym.CFArrayCreateMutable || !g_sym.CFDictionaryCreateMutable ||
        !g_sym.CFArrayGetCount || !g_sym.CFArrayGetValueAtIndex) {
        return NULL;
    }
    if (g_sym.CFGetTypeID && g_sym.CFArrayGetTypeID &&
        g_sym.CFGetTypeID(src_va) != g_sym.CFArrayGetTypeID()) {
        return NULL;
    }
    int32_t n = g_sym.CFArrayGetCount(src_va);
    if (n <= 0) {
        return NULL;
    }
    CFMutableArrayRef out_arr = g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
    if (!out_arr) {
        return NULL;
    }
    for (int32_t i = 0; i < n; i++) {
        CFDictionaryRef item = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex(src_va, i);
        if (!item || (g_sym.CFGetTypeID && g_sym.CFDictionaryGetTypeID &&
                      g_sym.CFGetTypeID(item) != g_sym.CFDictionaryGetTypeID())) {
            continue;
        }
        CFMutableDictionaryRef clean_va = g_sym.CFDictionaryCreateMutable(
            NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
        if (!clean_va) {
            continue;
        }
        int32_t e_x = 0, e_y = 0, e_w = 0, e_h = 0, e_sb = 0;
        int64_t vx = dict_get_i64_cstr_key(item, "originXPixels", &e_x);
        int64_t vy = dict_get_i64_cstr_key(item, "originYPixels", &e_y);
        int64_t vw = dict_get_i64_cstr_key(item, "widthPixels", &e_w);
        int64_t vh = dict_get_i64_cstr_key(item, "heightPixels", &e_h);
        if (e_x != 0 || vx < 0 || vx >= disp_w) vx = 0;
        if (e_y != 0 || vy < 0 || vy >= disp_h) vy = 0;
        if (e_w != 0 || vw <= 0 || vx + vw > disp_w) vw = disp_w - vx;
        if (e_h != 0 || vh <= 0 || vy + vh > disp_h) vh = disp_h - vy;

        dict_set_i64_cstr_key(clean_va, "originXPixels", vx);
        dict_set_i64_cstr_key(clean_va, "originYPixels", vy);
        dict_set_i64_cstr_key(clean_va, "widthPixels", vw);
        dict_set_i64_cstr_key(clean_va, "heightPixels", vh);

        int64_t sb_edge = dict_get_i64_cstr_key(item, "statusBarEdge", &e_sb);
        if (e_sb == 0 && sb_edge >= 0 && sb_edge <= 4) {
            dict_set_i64_cstr_key(clean_va, "statusBarEdge", sb_edge);
        }

        int64_t sx = vx, sy = vy, sw = vw, sh = vh;
        CFTypeRef raw_sa = dict_get_cstr_key(item, "safeArea");
        if (raw_sa != NULL && g_sym.CFGetTypeID && g_sym.CFDictionaryGetTypeID &&
            g_sym.CFGetTypeID(raw_sa) == g_sym.CFDictionaryGetTypeID()) {
            int32_t se = 0;
            int64_t tx = dict_get_i64_cstr_key((CFDictionaryRef)raw_sa, "originXPixels", &se);
            if (se == 0 && tx >= vx && tx < vx + vw) sx = tx;
            int64_t ty = dict_get_i64_cstr_key((CFDictionaryRef)raw_sa, "originYPixels", &se);
            if (se == 0 && ty >= vy && ty < vy + vh) sy = ty;
            int64_t tw = dict_get_i64_cstr_key((CFDictionaryRef)raw_sa, "widthPixels", &se);
            if (se == 0 && tw > 0 && sx + tw <= vx + vw) sw = tw;
            int64_t th = dict_get_i64_cstr_key((CFDictionaryRef)raw_sa, "heightPixels", &se);
            if (se == 0 && th > 0 && sy + th <= vy + vh) sh = th;
        }
        CFMutableDictionaryRef sa_dict = build_safe_area_rect_dict(sx, sy, sw, sh);
        if (sa_dict) {
            dict_set_val_cstr_key(clean_va, "safeArea", sa_dict);
            if (g_sym.CFRelease) g_sym.CFRelease(sa_dict);
        }

        g_sym.CFArrayAppendValue(out_arr, clean_va);
        if (g_sym.CFRelease) g_sym.CFRelease(clean_va);
    }
    if (g_sym.CFArrayGetCount(out_arr) <= 0) {
        if (g_sym.CFRelease) g_sym.CFRelease(out_arr);
        return NULL;
    }
    return out_arr;
}

/* Build canonical displays[0] (Main Center Screen):
 *   Verified against real-car Volvo S90 `car_info_last.bplist` (full-screen 748x856, 2,404B), Run 4 working
 *   `wireless_displays_last.bplist`, and Masno HW3 320.17.3 wireless AltScreen reference:
 *   - Emits the exact 8 stock keys of `libAirPlay.so!AirPlayInfoArrayAddScreenDisplay@0x1af78`
 *     (`uuid, features, primaryInputDevice, maxFPS, widthPixels, heightPixels, widthPhysical, heightPhysical`),
 *     without injecting synthetic `"type": 110` or synthetic `"viewAreas"` when `src` carries none.
 *   - Only preserves sanitized `viewAreas` + `initialViewArea` on `displays[0]` in `dual_mode` if `src`
 *     itself explicitly supplied a non-empty `viewAreas` array. */
static CFMutableDictionaryRef sanitize_main_display_dict(
    CFDictionaryRef src,
    int dual_mode
) {
    if (!src || !g_sym.CFDictionaryCreateMutable) {
        return NULL;
    }
    CFMutableDictionaryRef out = g_sym.CFDictionaryCreateMutable(
        NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
    if (!out) {
        return NULL;
    }
    char uuid_buf[96];
    if (!dict_extract_uuid_cstr(src, uuid_buf, sizeof(uuid_buf))) {
        snprintf(uuid_buf, sizeof(uuid_buf), "%s", "bc:75:36:00:00:01");
    }
    int32_t err = 0;
    int64_t w = dict_get_i64_cstr_key(src, "widthPixels", &err);
    if (err != 0 || w < 64) w = 748;
    w &= ~(int64_t)1;

    int64_t h = dict_get_i64_cstr_key(src, "heightPixels", &err);
    if (err != 0 || h < 64) h = 480;
    h &= ~(int64_t)1;

    int64_t w_mm = dict_get_i64_cstr_key(src, "widthPhysical", &err);
    if (err != 0 || w_mm <= 0) w_mm = 134;

    int64_t h_mm = dict_get_i64_cstr_key(src, "heightPhysical", &err);
    if (err != 0 || h_mm <= 0) h_mm = (h >= 800) ? 153 : 86;

    int64_t fps = dict_get_i64_cstr_key(src, "maxFPS", &err);
    if (err != 0 || fps <= 0 || fps > 60) fps = 60;

    int64_t feat = dict_get_i64_cstr_key(src, "features", &err);
    if (err != 0 || feat < 0) feat = 8;

    int64_t pid = dict_get_i64_cstr_key(src, "primaryInputDevice", &err);
    if (err != 0 || pid < 0) pid = 1;

    dict_set_str_cstr_key(out, "uuid", uuid_buf);
    dict_set_i64_cstr_key(out, "features", feat);
    dict_set_i64_cstr_key(out, "primaryInputDevice", pid);
    dict_set_i64_cstr_key(out, "maxFPS", fps);
    dict_set_i64_cstr_key(out, "widthPixels", w);
    dict_set_i64_cstr_key(out, "heightPixels", h);
    dict_set_i64_cstr_key(out, "widthPhysical", w_mm);
    dict_set_i64_cstr_key(out, "heightPhysical", h_mm);

    if (dual_mode) {
        CFArrayRef raw_va = (CFArrayRef)dict_get_cstr_key(src, "viewAreas");
        CFMutableArrayRef clean_va = sanitize_view_areas_array(raw_va, w, h);
        int32_t va_cnt = (clean_va && g_sym.CFArrayGetCount) ? g_sym.CFArrayGetCount(clean_va) : 0;
        if (clean_va && va_cnt > 0) {
            int32_t iva_err = 0;
            int64_t iva = dict_get_i64_cstr_key(src, "initialViewArea", &iva_err);
            if (iva_err != 0 || iva < 0 || iva >= va_cnt) {
                iva = 0;
            }
            dict_set_i64_cstr_key(out, "initialViewArea", iva);
            dict_set_val_cstr_key(out, "viewAreas", clean_va);
        }
        if (clean_va && g_sym.CFRelease) {
            g_sym.CFRelease(clean_va);
        }
    }
    return out;
}

/* Build canonical displays[1] (Instrument Cluster AltScreen, streamType=111):
 *   Verified against Volvo S90 `car_info_last.bplist`, DiPlay/ChairPlay `AirPlayInfoPlist.kt`, and
 *   mib2q-carplay `libaltscreen111_gen2.c`:
 *   - MUST preserve `"type": 111` (stripping `type=111` caused Run 3's immediate 19ms `/info` rejection);
 *   - MUST omit `"primaryInputDevice"` on non-HID cluster display (`features: 0`);
 *   - Caps wireless `maxFPS <= 30` to prevent 5 GHz Wi-Fi / usb0 main-screen starvation;
 *   - Preserves `"initialURL"`, `"viewAreas"` (without bogus `"uuid"`), and `"initialViewArea": 0`. */
static CFMutableDictionaryRef sanitize_alt_display_dict(
    CFDictionaryRef src,
    int *out_has_view_areas
) {
    if (out_has_view_areas) {
        *out_has_view_areas = 0;
    }
    if (!src || !g_sym.CFDictionaryCreateMutable) {
        return NULL;
    }
    CFMutableDictionaryRef out = g_sym.CFDictionaryCreateMutable(
        NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
    if (!out) {
        return NULL;
    }
    char uuid_buf[96];
    if (!dict_extract_uuid_cstr(src, uuid_buf, sizeof(uuid_buf))) {
        snprintf(uuid_buf, sizeof(uuid_buf), "%s", g_car_alt_uuid);
    }
    int32_t err = 0;
    int64_t w = dict_get_i64_cstr_key(src, "widthPixels", &err);
    if (err != 0 || w < 64) w = 640;
    w &= ~(int64_t)1;

    int64_t h = dict_get_i64_cstr_key(src, "heightPixels", &err);
    if (err != 0 || h < 64) h = 384;
    h &= ~(int64_t)1;

    int64_t w_mm = dict_get_i64_cstr_key(src, "widthPhysical", &err);
    if (err != 0 || w_mm <= 0) w_mm = 115;

    int64_t h_mm = dict_get_i64_cstr_key(src, "heightPhysical", &err);
    if (err != 0 || h_mm <= 0) h_mm = 69;

    int64_t fps = dict_get_i64_cstr_key(src, "maxFPS", &err);
    if (err != 0 || fps <= 0) fps = 30;
    if (fps > 30) fps = 30;

    dict_set_str_cstr_key(out, "uuid", uuid_buf);
    dict_set_i64_cstr_key(out, "type", 111);
    dict_set_i64_cstr_key(out, "features", 0);
    dict_set_i64_cstr_key(out, "maxFPS", fps);
    dict_set_i64_cstr_key(out, "widthPixels", w);
    dict_set_i64_cstr_key(out, "heightPixels", h);
    dict_set_i64_cstr_key(out, "widthPhysical", w_mm);
    dict_set_i64_cstr_key(out, "heightPhysical", h_mm);

    char raw_url_buf[160];
    raw_url_buf[0] = '\0';
    (void)dict_extract_cstr_key(src, "initialURL", raw_url_buf, sizeof(raw_url_buf));
    char eff_url_buf[160];
    resolve_effective_cluster_initial_url(raw_url_buf, eff_url_buf, sizeof(eff_url_buf));
    if (eff_url_buf[0] != '\0') {
        dict_set_str_cstr_key(out, "initialURL", eff_url_buf);
    }
    CFArrayRef raw_va = (CFArrayRef)dict_get_cstr_key(src, "viewAreas");
    CFMutableArrayRef clean_va = sanitize_view_areas_array(raw_va, w, h);
    int32_t va_cnt = (clean_va && g_sym.CFArrayGetCount) ? g_sym.CFArrayGetCount(clean_va) : 0;
    if (clean_va && va_cnt > 0) {
        int32_t iva_err = 0;
        int64_t iva = dict_get_i64_cstr_key(src, "initialViewArea", &iva_err);
        if (iva_err != 0 || iva < 0 || iva >= va_cnt) {
            iva = 0;
        }
        dict_set_i64_cstr_key(out, "initialViewArea", iva);
        dict_set_val_cstr_key(out, "viewAreas", clean_va);
        if (out_has_view_areas) {
            *out_has_view_areas = 1;
        }
    }
    if (clean_va && g_sym.CFRelease) {
        g_sym.CFRelease(clean_va);
    }
    return out;
}

/* Synthesize exact Volvo S90 IHU v3.2 AltScreen descriptor (640x384, safeArea 448x352 @ x=96,y=16) */
static CFDictionaryRef build_synthetic_volvo_altscreen_display(void) {
    if (!g_sym.CFDictionaryCreateMutable || !g_sym.CFArrayCreateMutable) {
        return NULL;
    }
    CFMutableDictionaryRef disp = g_sym.CFDictionaryCreateMutable(
        NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
    if (!disp) {
        return NULL;
    }
    dict_set_str_cstr_key(disp, "uuid", g_car_alt_uuid);
    dict_set_i64_cstr_key(disp, "type", 111);
    dict_set_i64_cstr_key(disp, "widthPixels", 640);
    dict_set_i64_cstr_key(disp, "heightPixels", 384);
    dict_set_i64_cstr_key(disp, "widthPhysical", 115);
    dict_set_i64_cstr_key(disp, "heightPhysical", 69);
    dict_set_i64_cstr_key(disp, "maxFPS", 30);
    dict_set_i64_cstr_key(disp, "features", 0);
    dict_set_i64_cstr_key(disp, "initialViewArea", 0);
    dict_set_str_cstr_key(
        disp, "initialURL", "maps:/car/instrumentcluster?showETA=yes&maneuverLayout=topAligned");

    CFMutableDictionaryRef va = g_sym.CFDictionaryCreateMutable(
        NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
    if (va) {
        dict_set_i64_cstr_key(va, "originXPixels", 0);
        dict_set_i64_cstr_key(va, "originYPixels", 0);
        dict_set_i64_cstr_key(va, "widthPixels", 640);
        dict_set_i64_cstr_key(va, "heightPixels", 384);
        CFMutableDictionaryRef sa_dict = build_safe_area_rect_dict(96, 16, 448, 352);
        if (sa_dict) {
            dict_set_val_cstr_key(va, "safeArea", sa_dict);
            g_sym.CFRelease(sa_dict);
        }
        CFMutableArrayRef va_arr = g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
        if (va_arr) {
            g_sym.CFArrayAppendValue(va_arr, va);
            dict_set_val_cstr_key(disp, "viewAreas", va_arr);
            g_sym.CFRelease(va_arr);
        }
        g_sym.CFRelease(va);
    }
    return disp;
}

static void dump_cfobj_bplist_to_paths_once(
    CFTypeRef obj,
    uint32_t *io_last_hash,
    const char *udisk_path,
    const char *tmp_path
) {
    if (!obj || !io_last_hash || !g_sym.CFBinaryPlistV0Create) {
        return;
    }
    size_t blen = 0;
    int32_t berr = 0;
    void *raw = g_sym.CFBinaryPlistV0Create(obj, &blen, &berr);
    if (!raw || berr != 0 || blen < 16U || blen > 32768U) {
        if (raw) free(raw);
        return;
    }
    const uint8_t *bytes = (const uint8_t *)raw;
    uint32_t fnv = 2166136261U;
    for (size_t i = 0; i < blen; i++) {
        fnv ^= (uint32_t)bytes[i];
        fnv *= 16777619U;
    }
    if (fnv == 0U) {
        fnv = 1U;
    }
    if (fnv != *io_last_hash) {
        *io_last_hash = fnv;
        const char *paths[2] = {udisk_path, tmp_path};
        for (int i = 0; i < 2; i++) {
            if (!paths[i]) continue;
            void *fp = fopen(paths[i], "wb");
            if (fp) {
                (void)fwrite(bytes, 1, blen, fp);
                fflush(fp);
                fclose(fp);
            }
        }
    }
    free(raw);
}

static void dump_wireless_displays_bplist_once(CFArrayRef displays) {
    dump_cfobj_bplist_to_paths_once(
        displays,
        &g_last_dumped_wireless_displays_hash,
        "/mnt/UDISK/logs/wireless_displays_last.bplist",
        "/tmp/logs/wireless_displays_last.bplist");
}

static void dump_car_info_bplist_once(const void *ptr, size_t len) {
    if (!ptr || len < 32U || len > 16384U) {
        return;
    }
    const uint8_t *bytes = (const uint8_t *)ptr;
    if (memcmp(bytes, "bplist00", 8) != 0) {
        return;
    }
    uint32_t fnv = 2166136261U;
    for (size_t i = 0; i < len; i++) {
        fnv ^= (uint32_t)bytes[i];
        fnv *= 16777619U;
    }
    if (fnv == 0U) {
        fnv = 1U;
    }
    if (fnv == g_last_dumped_car_info_hash) {
        return;
    }
    g_last_dumped_car_info_hash = fnv;
    const char *paths[2] = {
        "/mnt/UDISK/logs/car_info_last.bplist",
        "/tmp/logs/car_info_last.bplist"
    };
    for (int i = 0; i < 2; i++) {
        void *fp = fopen(paths[i], "wb");
        if (fp) {
            (void)fwrite(bytes, 1, len, fp);
            fflush(fp);
            fclose(fp);
        }
    }
}

/* =========================================================================
 * LINK 1: GET /info Dual-Screen Descriptor Capture & AirPlay Passthrough
 * ========================================================================= */

__attribute__((visibility("default")))
CFTypeRef CFBinaryPlistV0CreateWithData(const void *ptr, size_t len, int32_t *outErr) {
    resolve_symbols_once();
    if (!g_sym.real_CFBinaryPlistV0CreateWithData) {
        if (outErr) {
            *outErr = kUnsupportedErr;
        }
        return NULL;
    }
    CFTypeRef plist = g_sym.real_CFBinaryPlistV0CreateWithData(ptr, len, outErr);
    if (!g_is_carplay_proxy || !plist || !g_sym.CFArrayGetCount || !g_sym.CFPropertyListCreateDeepCopy) {
        return plist;
    }
    if (g_sym.CFGetTypeID && g_sym.CFDictionaryGetTypeID &&
        g_sym.CFGetTypeID(plist) != g_sym.CFDictionaryGetTypeID()) {
        return plist;
    }

    /* Inspect whether this parsed binary plist is the Car's GET /info dictionary containing "displays" */
    CFArrayRef displays = (CFArrayRef)dict_get_cstr_key((CFDictionaryRef)plist, "displays");
    CFTypeRef info_peer_key = dict_get_cstr_key((CFDictionaryRef)plist, "modes");
    if (!info_peer_key) {
        info_peer_key = dict_get_cstr_key((CFDictionaryRef)plist, "audioFormats");
    }
    if (!info_peer_key) {
        info_peer_key = dict_get_cstr_key((CFDictionaryRef)plist, "features");
    }
    if (displays && info_peer_key &&
        (!g_sym.CFGetTypeID || !g_sym.CFArrayGetTypeID ||
         g_sym.CFGetTypeID(displays) == g_sym.CFArrayGetTypeID())) {
        int32_t count = g_sym.CFArrayGetCount(displays);
        pthread_mutex_lock(&g_state_lock);
        dump_car_info_bplist_once(ptr, len);
        if (g_car_displays && g_sym.CFRelease) {
            g_sym.CFRelease(g_car_displays);
            g_car_displays = NULL;
        }
        if (g_car_ext_features && g_sym.CFRelease) {
            g_sym.CFRelease(g_car_ext_features);
            g_car_ext_features = NULL;
        }
        if (count >= 2) {
            g_car_displays = (CFArrayRef)g_sym.CFPropertyListCreateDeepCopy(NULL, displays, 0);
            CFArrayRef ext = (CFArrayRef)dict_get_cstr_key((CFDictionaryRef)plist, "extendedFeatures");
            if (ext) {
                g_car_ext_features = (CFArrayRef)g_sym.CFPropertyListCreateDeepCopy(NULL, ext, 0);
            }
            int64_t d1_w = 0;
            int64_t d1_h = 0;
            int d1_has_va = 0;
            CFDictionaryRef disp1 = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex(displays, 1);
            if (disp1) {
                int32_t derr = 0;
                d1_w = dict_get_i64_cstr_key(disp1, "widthPixels", &derr);
                d1_h = dict_get_i64_cstr_key(disp1, "heightPixels", &derr);
                CFArrayRef raw_va = (CFArrayRef)dict_get_cstr_key(disp1, "viewAreas");
                if (raw_va && g_sym.CFArrayGetCount(raw_va) > 0) {
                    d1_has_va = 1;
                }
                char ubuf[96];
                if (dict_extract_uuid_cstr(disp1, ubuf, sizeof(ubuf))) {
                    memcpy(g_car_alt_uuid, ubuf, sizeof(g_car_alt_uuid));
                    g_car_alt_uuid[sizeof(g_car_alt_uuid) - 1] = '\0';
                }
            }
            g_has_dual_displays = 1;
            g_car_alt_has_view_areas = d1_has_va;
            g_wireless_info_tier = 0;
            g_wireless_info_tier_proven = 0;
            g_wireless_info_awaiting_streams = 0;
            char ilog[192];
            snprintf(
                ilog,
                sizeof(ilog),
                "[link1] captured dual-screen displays[0..%d] (displays[1]=%lldx%lld uuid=%s viewAreas=%d) from vehicle GET /info",
                (int)(count - 1),
                (long long)d1_w,
                (long long)d1_h,
                g_car_alt_uuid,
                d1_has_va);
            bridge_log(ilog);
        } else {
            g_has_dual_displays = 0;
            g_car_alt_has_view_areas = 0;
            g_wireless_info_tier = 0;
            g_wireless_info_tier_proven = 0;
            g_wireless_info_awaiting_streams = 0;
            bridge_log("[link1] vehicle GET /info advertised 1 display (stock head unit)");
        }
        pthread_mutex_unlock(&g_state_lock);
    }
    return plist;
}

__attribute__((visibility("default")))
CFTypeRef AirPlayReceiverServerPlatformCopyProperty(
    void *inServer,
    uint32_t inFlags,
    CFStringRef inProp,
    CFTypeRef inQualifier,
    int32_t *outErr
) {
    resolve_symbols_once();
    if (!g_sym.real_AirPlayReceiverServerPlatformCopyProperty) {
        if (outErr) {
            *outErr = kUnsupportedErr;
        }
        return NULL;
    }

    CFTypeRef base_val = g_sym.real_AirPlayReceiverServerPlatformCopyProperty(
        inServer, inFlags, inProp, inQualifier, outErr);
    if (!g_is_carplay_proxy || !inProp) {
        return base_val;
    }

    int forced = force_altscreen_enabled();
    pthread_mutex_lock(&g_state_lock);
    int active_dual = g_has_dual_displays || forced;
    int tier = forced ? 0 : g_wireless_info_tier;

    if (active_dual && cfstr_equals(inProp, "displays") && base_val &&
        g_sym.CFArrayCreateMutable && g_sym.CFArrayGetCount && g_sym.CFArrayGetValueAtIndex) {
        CFDictionaryRef src_d0 = NULL;
        if (g_sym.CFArrayGetCount((CFArrayRef)base_val) >= 1) {
            src_d0 = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex((CFArrayRef)base_val, 0);
        } else if (g_car_displays && g_sym.CFArrayGetCount(g_car_displays) >= 1) {
            src_d0 = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex(g_car_displays, 0);
        }

        CFDictionaryRef src_d1 = NULL;
        CFDictionaryRef temp_synth_d1 = NULL;
        if (g_car_displays && g_sym.CFArrayGetCount(g_car_displays) >= 2) {
            src_d1 = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex(g_car_displays, 1);
        } else if (g_sym.CFArrayGetCount((CFArrayRef)base_val) >= 2) {
            src_d1 = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex((CFArrayRef)base_val, 1);
        } else if (forced) {
            temp_synth_d1 = build_synthetic_volvo_altscreen_display();
            src_d1 = temp_synth_d1;
        }

        CFMutableArrayRef sanitized = g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
        if (sanitized && src_d0) {
            int alt_has_va = 0;
            CFMutableDictionaryRef clean_d1 = NULL;
            /* 2-Attempt Guard (proven by Run 3 app.log L287..L372):
             * iOS only tries GET /info TWICE (~1.7s apart) per Wi-Fi handover before dropping back to BT RFCOMM!
             *   - tier == 0 (Attempt 1): Canonical 320.17.3 Dual-Screen (`displays[0]` type=110 + `displays[1]` type=111)
             *   - tier >= 1 (Attempt 2, +1.7s on same Wi-Fi association!): Pure Stock 8-key Single-Screen `displays[0]` */
            if (tier == 0 && src_d1) {
                clean_d1 = sanitize_alt_display_dict(src_d1, &alt_has_va);
            }
            int dual_mode = (clean_d1 != NULL) ? 1 : 0;
            CFMutableDictionaryRef clean_d0 = sanitize_main_display_dict(src_d0, dual_mode);
            if (clean_d0) {
                g_sym.CFArrayAppendValue(sanitized, clean_d0);
                g_sym.CFRelease(clean_d0);
            }
            if (clean_d1) {
                g_sym.CFArrayAppendValue(sanitized, clean_d1);
                g_sym.CFRelease(clean_d1);
            }
            g_car_alt_has_view_areas = alt_has_va;
            if (!forced && !g_wireless_info_tier_proven) {
                g_wireless_info_awaiting_streams = 1;
            }
            dump_wireless_displays_bplist_once(sanitized);
            g_sym.CFRelease(base_val);
            base_val = sanitized;
            if (outErr) {
                *outErr = kNoErr;
            }
            char dlog[160];
            snprintf(
                dlog,
                sizeof(dlog),
                "[link1] served sanitized /info displays (count=%d tier=%d viewAreas=%d)",
                (int)g_sym.CFArrayGetCount(sanitized),
                tier,
                alt_has_va);
            bridge_log(dlog);
        } else if (sanitized) {
            g_sym.CFRelease(sanitized);
        }
        if (temp_synth_d1) {
            g_sym.CFRelease(temp_synth_d1);
        }
    } else if (active_dual && cfstr_equals(inProp, "extendedFeatures") && g_sym.CFArrayCreateMutable) {
        int want_vocoder = (cfarray_contains_cstr((CFArrayRef)base_val, "vocoderInfo") ||
                            cfarray_contains_cstr(g_car_ext_features, "vocoderInfo"));
        int want_enh_siri = (cfarray_contains_cstr((CFArrayRef)base_val, "enhancedSiri") ||
                             cfarray_contains_cstr(g_car_ext_features, "enhancedSiri"));
        if (tier >= 1) {
            /* Tier 1 (Attempt 2, +1.7s): Immediate pure stock single-screen fallback matching 2026-08-07 wireless */
            if (base_val) {
                g_sym.CFRelease(base_val);
                base_val = NULL;
            }
            if (want_vocoder && g_sym.CFArrayAppendCString) {
                CFMutableArrayRef ext_single = g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
                if (ext_single) {
                    g_sym.CFArrayAppendCString(ext_single, "vocoderInfo", (size_t)-1);
                    base_val = ext_single;
                    if (outErr) *outErr = kNoErr;
                }
            } else if (outErr) {
                *outErr = kUnsupportedErr;
            }
            bridge_log("[link1] tier=1 single-screen fallback: suppressed altScreen/viewAreas extendedFeatures");
        } else {
            int advertise_va = (g_car_alt_has_view_areas || (forced && !g_has_dual_displays));
            CFMutableArrayRef ext = g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
            if (ext && g_sym.CFArrayAppendCString) {
                g_sym.CFArrayAppendCString(ext, "altScreen", (size_t)-1);
                if (advertise_va) {
                    g_sym.CFArrayAppendCString(ext, "viewAreas", (size_t)-1);
                }
                if (want_enh_siri) {
                    g_sym.CFArrayAppendCString(ext, "enhancedSiri", (size_t)-1);
                }
                if (want_vocoder) {
                    g_sym.CFArrayAppendCString(ext, "vocoderInfo", (size_t)-1);
                }
                if (base_val) {
                    g_sym.CFRelease(base_val);
                }
                base_val = ext;
                if (outErr) {
                    *outErr = kNoErr;
                }
                char elog[160];
                snprintf(
                    elog,
                    sizeof(elog),
                    "[link1] advertised whitelisted extendedFeatures (tier=%d altScreen=1 viewAreas=%d enhSiri=%d vocoder=%d)",
                    tier,
                    advertise_va,
                    want_enh_siri,
                    want_vocoder);
                bridge_log(elog);
            } else if (ext) {
                g_sym.CFRelease(ext);
            }
        }
    } else if (active_dual && tier == 0 && cfstr_equals(inProp, "hidDevices") &&
               g_sym.CFArrayCreateMutable && g_sym.CFDictionaryCreateMutable && g_sym.CFDictionarySetData) {
        int zoom_steps = cluster_zoom_target_steps();
        if (zoom_steps > 0 && g_car_alt_uuid[0] != '\0') {
            CFMutableArrayRef mut_hids = (base_val != NULL && g_sym.CFArrayCreateMutableCopy)
                ? g_sym.CFArrayCreateMutableCopy(NULL, 0, (CFArrayRef)base_val)
                : g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
            if (mut_hids) {
                int already_present = 0;
                int32_t hn = g_sym.CFArrayGetCount ? g_sym.CFArrayGetCount(mut_hids) : 0;
                for (int32_t hi = 0; hi < hn; hi++) {
                    CFDictionaryRef hitem = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex(mut_hids, hi);
                    char huuid[96];
                    if (dict_extract_uuid_cstr(hitem, huuid, sizeof(huuid)) &&
                        strcmp(huuid, ALTSCREEN_CLUSTER_ZOOM_HID_UUID) == 0) {
                        already_present = 1;
                        break;
                    }
                }
                if (!already_present) {
                    CFMutableDictionaryRef zhid = build_cluster_zoom_hid_dict(g_car_alt_uuid);
                    if (zhid) {
                        g_sym.CFArrayAppendValue(mut_hids, zhid);
                        if (g_sym.CFRelease) g_sym.CFRelease(zhid);
                    }
                }
                if (base_val && g_sym.CFRelease) {
                    g_sym.CFRelease(base_val);
                }
                base_val = mut_hids;
                if (outErr) {
                    *outErr = kNoErr;
                }
                char hlog[160];
                snprintf(
                    hlog,
                    sizeof(hlog),
                    "[link1] advertised virtual Cluster Zoom HID (0x0C/0x022D..022E steps=%d displayUUID=%s)",
                    zoom_steps,
                    g_car_alt_uuid);
                bridge_log(hlog);
            }
        }
    } else if (active_dual && tier >= 1 && cfstr_equals(inProp, "vehicleInformation")) {
        /* Suppress any instrumentCluster metadata when degraded to Tier 1 single-screen fallback */
        if (base_val && g_sym.CFRelease) {
            g_sym.CFRelease(base_val);
        }
        base_val = NULL;
        if (outErr) {
            *outErr = kUnsupportedErr;
        }
    }
    pthread_mutex_unlock(&g_state_lock);
    return base_val;
}

/* Hook 9 (V4.0.4 libAirPlay.so@0x00b738, called via R_ARM_JUMP_SLOT@0x036688 from _requestProcessInfo@0x00c5b8):
 * V4.0.4 `libAirPlay.so` reports `sourceVersion="320.17.3"` (`features=0x6104040280`), but its `AirPlayCopyServerInfo`
 * contains ZERO occurrences of `"enabledFeatures"`. Under `sourceVersion >= 320`, iOS `APEndpointCarPlay` runs
 * `carEndpoint_checkCarPlayFeatureAcceptance`, which immediately aborts `GET /info` in ~30 ms (`altScreen not defined
 * but display structures found`) unless root `/info` AND root `SETUP` responses carry `"enabledFeatures"`. */
__attribute__((visibility("default")))
CFDictionaryRef AirPlayCopyServerInfo(void *inSession, CFArrayRef inProperties, int32_t *outErr) {
    resolve_symbols_once();
    if (!g_sym.real_AirPlayCopyServerInfo) {
        if (outErr) {
            *outErr = kUnsupportedErr;
        }
        return NULL;
    }
    CFDictionaryRef base_info = g_sym.real_AirPlayCopyServerInfo(inSession, inProperties, outErr);
    if (!g_is_carplay_proxy || !base_info || !g_sym.CFDictionaryCreateMutableCopy) {
        return base_info;
    }
    if (g_sym.CFGetTypeID && g_sym.CFDictionaryGetTypeID &&
        g_sym.CFGetTypeID(base_info) != g_sym.CFDictionaryGetTypeID()) {
        return base_info;
    }

    int forced = force_altscreen_enabled();
    pthread_mutex_lock(&g_state_lock);
    int active_dual = g_has_dual_displays || forced;
    int tier = forced ? 0 : g_wireless_info_tier;
    int advertise_va = (g_car_alt_has_view_areas || (forced && !g_has_dual_displays));

    CFArrayRef disps = (CFArrayRef)dict_get_cstr_key(base_info, "displays");
    int32_t disp_cnt = (disps && g_sym.CFArrayGetCount) ? g_sym.CFArrayGetCount(disps) : 0;
    int requested_ef = (inProperties != NULL && cfarray_contains_cstr(inProperties, "enabledFeatures"));

    if (active_dual && tier == 0 && (disp_cnt >= 2 || requested_ef)) {
        CFMutableDictionaryRef mut_info = g_sym.CFDictionaryCreateMutableCopy(NULL, 0, base_info);
        if (mut_info) {
            merge_enabled_features_into_dict(mut_info, advertise_va);
            if (disp_cnt >= 2) {
                dump_cfobj_bplist_to_paths_once(
                    mut_info,
                    &g_last_dumped_wireless_info_t0_hash,
                    "/mnt/UDISK/logs/wireless_info_tier0.bplist",
                    "/tmp/logs/wireless_info_tier0.bplist");
            }
            if (g_sym.CFRelease) {
                g_sym.CFRelease(base_info);
            }
            base_info = mut_info;
            char ilog[160];
            snprintf(
                ilog,
                sizeof(ilog),
                "[link1] AirPlayCopyServerInfo injected root enabledFeatures (tier=0 altScreen=1 viewAreas=%d)",
                advertise_va);
            bridge_log(ilog);
        }
    } else if (active_dual && tier >= 1 && disp_cnt == 1) {
        dump_cfobj_bplist_to_paths_once(
            base_info,
            &g_last_dumped_wireless_info_t1_hash,
            "/mnt/UDISK/logs/wireless_info_tier1.bplist",
            "/tmp/logs/wireless_info_tier1.bplist");
    }
    pthread_mutex_unlock(&g_state_lock);
    return base_info;
}

/* =========================================================================
 * LINK 2: streamType=111 (AltScreen) Dual-Key H.264 Relay & RTSP Proxy
 * ========================================================================= */

typedef struct {
    int refcount;
    int pipe_rd;
    int pipe_wr;
    char method[16];
    CFDictionaryRef req_plist;
    void *msg;
    int32_t enqueue_err;
    int done;
} rtsp_wait_ctx_t;

typedef struct {
    char alt_uuid[96];
} teardown_111_job_t;

/* Verified at libCoreUtils.so dispatch_async_f@0x44260..0x44290:
 * queue magic == 0x64717565 ('dque') and refCount [q+4] > 0 guarantee work callback execution. */
static int is_dispatch_queue_live(const void *q) {
    if (!q) {
        return 0;
    }
    return (*(const uint32_t *)q == 0x64717565U &&
            *(const int32_t *)((const uint8_t *)q + 4U) > 0);
}

static void rtsp_wait_ctx_release(rtsp_wait_ctx_t *ctx) {
    if (__atomic_sub_fetch(&ctx->refcount, 1, __ATOMIC_ACQ_REL) == 0) {
        if (ctx->req_plist && g_sym.CFRelease) {
            g_sym.CFRelease(ctx->req_plist);
        }
        if (ctx->msg && g_sym.CFRelease) {
            g_sym.CFRelease(ctx->msg);
        }
        if (ctx->pipe_rd >= 0) {
            close(ctx->pipe_rd);
        }
        if (ctx->pipe_wr >= 0) {
            close(ctx->pipe_wr);
        }
        free(ctx);
    }
}

static void car_rtsp_noop_completion_cb(void *msg) {
    (void)msg;
}

static void car_rtsp_completion_cb(void *msg) {
    /* Verified in libCoreUtils.so HTTPClientSendMessageSync (0x49694): [msg + 0x8F0] is userContext1 */
    rtsp_wait_ctx_t *ctx = *(rtsp_wait_ctx_t **)((uint8_t *)msg + 0x8F0);
    if (!ctx) {
        return;
    }
    ctx->done = 1;
    uint8_t b = 1;
    (void)write(ctx->pipe_wr, &b, 1);
    rtsp_wait_ctx_release(ctx);
}

/* Runs serialized on *gAirPlayQueue so GetHTTPRequestCSeqNumber() + HTTPClientSendMessage(*gAirPlayClient)
 * execute atomically in strict CSeq order without racing main-screen RTSP commands or TeardownProxyClient. */
static void car_rtsp_enqueue_on_queue_cb(void *arg) {
    rtsp_wait_ctx_t *wctx = (rtsp_wait_ctx_t *)arg;
    void *client = (g_sym.gAirPlayClient_ptr != NULL) ? *g_sym.gAirPlayClient_ptr : NULL;
    if (!client || !g_sym.CreateHTTPRequestMsgWithPList || !g_sym.HTTPClientSendMessage || !g_sym.GetRtspURL) {
        wctx->enqueue_err = kUnsupportedErr;
        uint8_t b = 1;
        (void)write(wctx->pipe_wr, &b, 1);
        rtsp_wait_ctx_release(wctx);
        return;
    }

    const char *rtsp_url = g_sym.GetRtspURL();
    if (!rtsp_url) {
        rtsp_url = "rtsp://localhost/stream";
    }
    void *msg = NULL;
    int32_t err = g_sym.CreateHTTPRequestMsgWithPList(&msg, wctx->method, rtsp_url, wctx->req_plist);
    if (err != 0 || !msg) {
        wctx->enqueue_err = err ? err : kParamErr;
        uint8_t b = 1;
        (void)write(wctx->pipe_wr, &b, 1);
        rtsp_wait_ctx_release(wctx);
        return;
    }

    wctx->msg = msg;
    *(void **)((uint8_t *)msg + 0x8F0) = wctx;
    *(void **)((uint8_t *)msg + 0x904) = (void *)&car_rtsp_completion_cb;

    err = g_sym.HTTPClientSendMessage(client, msg);
    if (err != 0) {
        wctx->enqueue_err = err;
        uint8_t b = 1;
        (void)write(wctx->pipe_wr, &b, 1);
        rtsp_wait_ctx_release(wctx);
    }
}

static int send_car_rtsp_plist_sync(const char *method, CFDictionaryRef req_plist, CFDictionaryRef *out_resp_plist) {
    if (out_resp_plist) {
        *out_resp_plist = NULL;
    }
    if (!method || !req_plist || !g_sym.CreateHTTPRequestMsgWithPList ||
        !g_sym.HTTPClientSendMessage || !g_sym.GetRtspURL) {
        return kUnsupportedErr;
    }
    if ((g_sym.gAirPlayClient_ptr != NULL) && (*g_sym.gAirPlayClient_ptr == NULL)) {
        return kUnsupportedErr;
    }

    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) {
        return kParamErr;
    }

    rtsp_wait_ctx_t *wctx = (rtsp_wait_ctx_t *)calloc(1, sizeof(rtsp_wait_ctx_t));
    if (!wctx) {
        close(pfd[0]);
        close(pfd[1]);
        return kParamErr;
    }
    wctx->refcount = 2; /* 1 for caller, 1 for gAirPlayQueue enqueue -> completion callback chain */
    wctx->pipe_rd = pfd[0];
    wctx->pipe_wr = pfd[1];
    snprintf(wctx->method, sizeof(wctx->method), "%s", method);
    wctx->req_plist = g_sym.CFRetain ? (CFDictionaryRef)g_sym.CFRetain(req_plist) : req_plist;

    void *ap_queue = (g_sym.gAirPlayQueue_ptr != NULL) ? *g_sym.gAirPlayQueue_ptr : NULL;
    if (g_sym.dispatch_async_f && is_dispatch_queue_live(ap_queue)) {
        g_sym.dispatch_async_f(ap_queue, wctx, &car_rtsp_enqueue_on_queue_cb);
    } else {
        car_rtsp_enqueue_on_queue_cb(wctx);
    }

    /* Monotonic 3000 ms poll wait (immune to iAP2 0x4E0B wall-clock jumps) */
    struct pollfd pf;
    pf.fd = wctx->pipe_rd;
    pf.events = POLLIN;
    pf.revents = 0;
    int prc;
    do {
        prc = poll(&pf, 1, 3000);
    } while (prc < 0 && *__errno_location() == EINTR);

    if (prc <= 0) {
        rtsp_wait_ctx_release(wctx);
        return kTimeoutErr;
    }
    if (wctx->enqueue_err != 0 || !wctx->msg) {
        int32_t e = wctx->enqueue_err ? wctx->enqueue_err : kUnsupportedErr;
        rtsp_wait_ctx_release(wctx);
        return e;
    }

    void *msg = wctx->msg;
    int32_t transport_err = *(int32_t *)((uint8_t *)msg + 0x8E8);
    int32_t http_status = *(int32_t *)((uint8_t *)msg + 0x478);

    if (transport_err != 0 || http_status < 200 || http_status >= 300) {
        rtsp_wait_ctx_release(wctx);
        return transport_err ? transport_err : kUnsupportedErr;
    }

    if (out_resp_plist && g_sym.real_CFBinaryPlistV0CreateWithData) {
        const void *body_ptr = *(const void **)((uint8_t *)msg + 0x49CU);
        size_t body_len = *(size_t *)((uint8_t *)msg + 0x49CU + sizeof(void *));
        if (body_ptr && body_len > 0) {
            int32_t perr = 0;
            *out_resp_plist = (CFDictionaryRef)g_sym.real_CFBinaryPlistV0CreateWithData(body_ptr, body_len, &perr);
        }
    }
    rtsp_wait_ctx_release(wctx);
    return kNoErr;
}

static int derive_car_altscreen_aes_ctr(uint64_t conn_id, aes_ctr_ctx_t *out_aes) {
    if (!g_sym.sessionAesKey_ptr || !g_sym.SHA512_Init_compat ||
        !g_sym.SHA512_Update_compat || !g_sym.SHA512_Final_compat || !g_sym.AES_CTR_Init) {
        return -1;
    }
    char label_key[64];
    char label_iv[64];
    uint8_t digest_key[64];
    uint8_t digest_iv[64];
    sha512_ctx_t sctx;

    int klen = snprintf(label_key, sizeof(label_key), "AirPlayStreamKey%llu", (unsigned long long)conn_id);
    int ilen = snprintf(label_iv, sizeof(label_iv), "AirPlayStreamIV%llu", (unsigned long long)conn_id);
    if (klen <= 0 || ilen <= 0) {
        return -1;
    }

    g_sym.SHA512_Init_compat(&sctx);
    g_sym.SHA512_Update_compat(&sctx, label_key, (size_t)klen);
    g_sym.SHA512_Update_compat(&sctx, g_sym.sessionAesKey_ptr, 16);
    g_sym.SHA512_Final_compat(digest_key, &sctx);

    g_sym.SHA512_Init_compat(&sctx);
    g_sym.SHA512_Update_compat(&sctx, label_iv, (size_t)ilen);
    g_sym.SHA512_Update_compat(&sctx, g_sym.sessionAesKey_ptr, 16);
    g_sym.SHA512_Final_compat(digest_iv, &sctx);

    return g_sym.AES_CTR_Init(out_aes, digest_key, digest_iv);
}

static int connect_car_altscreen_tcp(uint16_t car_port) {
    struct sockaddr_in6 peer6;
    memset(&peer6, 0, sizeof(peer6));
    int have_peer = 0;
    if (g_sym.HTTPClientGetPeerAddress && g_sym.gAirPlayClient_ptr && *g_sym.gAirPlayClient_ptr) {
        size_t peer_len = 0;
        if (g_sym.HTTPClientGetPeerAddress(*g_sym.gAirPlayClient_ptr, &peer6, sizeof(peer6), &peer_len) == 0 &&
            (peer6.sin6_family == AF_INET6 || peer6.sin6_family == AF_INET)) {
            have_peer = 1;
        }
    }

    int domain = (have_peer && peer6.sin6_family == AF_INET) ? AF_INET : AF_INET6;
    int fd = socket(domain, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    int one = 1;
    int sndbuf = ALTSCREEN_STREAM_SOCKBUF_BYTES;
    struct timeval_arm32 snd_tv;
    snd_tv.tv_sec = 2;
    snd_tv.tv_usec = 0;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));
    /* Match CarPlayProxy@0x45a80 main-screen SocketSetQoS(fd, 12) (CS4 Video DSCP 0x80) on usb0 */
    if (g_sym.SocketSetQoS) {
        (void)g_sym.SocketSetQoS(fd, ALTSCREEN_SOCKET_QOS_VIDEO);
    }

    if (domain == AF_INET) {
        struct sockaddr_in sin4;
        memcpy(&sin4, &peer6, sizeof(sin4));
        sin4.sin_port = htons(car_port);
        if (connect(fd, (const struct sockaddr *)&sin4, sizeof(sin4)) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    }

    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(car_port);
    if (have_peer) {
        memcpy(sin6.sin6_addr, peer6.sin6_addr, 16);
        sin6.sin6_scope_id = peer6.sin6_scope_id ? peer6.sin6_scope_id : if_nametoindex("usb0");
    } else {
        const uint8_t *peer_base = (g_sym.gPeerAddr_ptr != NULL)
            ? g_sym.gPeerAddr_ptr
            : (const uint8_t *)CARPLAYPROXY_CAR_SOCKADDR6_VA;
        memcpy(sin6.sin6_addr, peer_base + 8U, 16);
        sin6.sin6_scope_id = if_nametoindex("usb0");
    }

    if (connect(fd, (const struct sockaddr *)&sin6, sizeof(sin6)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_nosig_all(int fd, const uint8_t *ptr, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, ptr + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && *__errno_location() == EINTR) {
                continue;
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static void request_altscreen_keyframe_cmd(void *inSession, const char *alt_uuid) {
    if (!inSession || !g_sym.AirPlayReceiverSessionSendCommand || !g_sym.CFDictionaryCreateMutable) {
        return;
    }
    CFMutableDictionaryRef cmd = g_sym.CFDictionaryCreateMutable(
        NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
    if (!cmd) {
        return;
    }
    dict_set_str_cstr_key(cmd, "type", "forceKeyFrame");
    if (alt_uuid && alt_uuid[0] != '\0') {
        /* Match libAirPlay.so@0x1a328..0x1a660 ("params": {"displayUUID": ...}) AND legacy top-level "uuid" */
        dict_set_str_cstr_key(cmd, "uuid", alt_uuid);
        CFMutableDictionaryRef params = g_sym.CFDictionaryCreateMutable(
            NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
        if (params) {
            dict_set_str_cstr_key(params, "displayUUID", alt_uuid);
            dict_set_str_cstr_key(params, "uuid", alt_uuid);
            dict_set_val_cstr_key(cmd, "params", params);
            if (g_sym.CFRelease) {
                g_sym.CFRelease(params);
            }
        }
    }
    (void)g_sym.AirPlayReceiverSessionSendCommand(inSession, cmd, NULL, NULL);
    if (g_sym.CFRelease) {
        g_sym.CFRelease(cmd);
    }
}

static void send_cluster_hid_zoom_step(altscreen_relay_t *r) {
    if (!r || !r->session || __atomic_load_n(&r->closing, __ATOMIC_ACQUIRE) ||
        r->zoom_sent_steps == r->zoom_target_steps ||
        !g_sym.AirPlayReceiverSessionSendCommand ||
        !g_sym.CFDictionaryCreateMutable || !g_sym.CFDictionarySetData) {
        return;
    }
    int zoom_in = (r->zoom_sent_steps < r->zoom_target_steps) ? 1 : 0;
    /* Apple MFi Consumer Control selector:
     *   1 = AC Zoom In  (0x022D -> CPInstrumentClusterControllerDidZoomIn)
     *   2 = AC Zoom Out (0x022E -> CPInstrumentClusterControllerDidZoomOut)
     *   0 = Release     (0x0000) */
    uint8_t press_and_release[2];
    press_and_release[0] = zoom_in ? 0x01U : 0x02U;
    press_and_release[1] = 0x00U;
    for (int i = 0; i < 2; i++) {
        if (__atomic_load_n(&r->closing, __ATOMIC_ACQUIRE)) {
            return;
        }
        CFMutableDictionaryRef cmd = g_sym.CFDictionaryCreateMutable(
            NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
        if (!cmd) {
            return;
        }
        dict_set_str_cstr_key(cmd, "type", "hidSendReport");
        dict_set_str_cstr_key(cmd, "uuid", ALTSCREEN_CLUSTER_ZOOM_HID_UUID);
        dict_set_data_cstr_key(cmd, "hidReport", &press_and_release[i], 1U);
        (void)g_sym.AirPlayReceiverSessionSendCommand(r->session, cmd, NULL, NULL);
        if (g_sym.CFRelease) {
            g_sym.CFRelease(cmd);
        }
    }
    if (zoom_in) {
        r->zoom_sent_steps++;
    } else {
        r->zoom_sent_steps--;
    }
    char zlog[160];
    snprintf(
        zlog,
        sizeof(zlog),
        "[link2] sent virtual Cluster HID %s (%s) -> level %d/%d",
        zoom_in ? "AC Zoom In" : "AC Zoom Out",
        zoom_in ? "0x022D" : "0x022E",
        r->zoom_sent_steps,
        r->zoom_target_steps);
    bridge_log(zlog);
}

static int avcc_payload_contains_idr(const uint8_t *au, uint32_t len) {
    uint32_t off = 0U;
    while (off + 5U <= len) {
        if (au[off] == 0U && au[off + 1U] == 0U && au[off + 2U] == 0U && au[off + 3U] == 1U) {
            if ((au[off + 4U] & 0x1FU) == 5U) {
                return 1;
            }
            off += 4U;
            continue;
        }
        uint32_t nal_len = ((uint32_t)au[off] << 24) | ((uint32_t)au[off + 1U] << 16) |
                           ((uint32_t)au[off + 2U] << 8) | (uint32_t)au[off + 3U];
        if ((au[off + 4U] & 0x1FU) == 5U) {
            return 1;
        }
        if (nal_len == 0U || off + 4U + nal_len > len) {
            break;
        }
        off += 4U + nal_len;
    }
    return 0;
}

/* Verified against CarPlayProxy ProxyScreenUninit@0x46470..0x4652c:
 * Enqueues RTSP TEARDOWN(111) asynchronously on *gAirPlayQueue (HTTPClientSendMessage retains msg internally),
 * avoiding 3000 ms synchronous stalls inside AirPlayReceiverSessionTearDown while preserving FIFO CSeq order. */
static void car_rtsp_teardown_111_on_queue_cb(void *arg) {
    teardown_111_job_t *job = (teardown_111_job_t *)arg;
    void *client = (g_sym.gAirPlayClient_ptr != NULL) ? *g_sym.gAirPlayClient_ptr : NULL;
    if (client && g_sym.CFDictionaryCreateMutable && g_sym.CFArrayCreateMutable &&
        g_sym.CreateHTTPRequestMsgWithPList && g_sym.HTTPClientSendMessage && g_sym.GetRtspURL) {
        CFMutableDictionaryRef req = g_sym.CFDictionaryCreateMutable(
            NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
        CFMutableArrayRef arr = g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
        CFMutableDictionaryRef item = g_sym.CFDictionaryCreateMutable(
            NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
        if (req && arr && item) {
            dict_set_i64_cstr_key(item, "type", 111);
            if (job->alt_uuid[0] != '\0') {
                dict_set_str_cstr_key(item, "uuid", job->alt_uuid);
            }
            g_sym.CFArrayAppendValue(arr, item);
            dict_set_val_cstr_key(req, "streams", arr);
            const char *rtsp_url = g_sym.GetRtspURL();
            if (!rtsp_url) {
                rtsp_url = "rtsp://localhost/stream";
            }
            void *msg = NULL;
            if (g_sym.CreateHTTPRequestMsgWithPList(&msg, "TEARDOWN", rtsp_url, req) == 0 && msg) {
                *(void **)((uint8_t *)msg + 0x8F0) = NULL;
                *(void **)((uint8_t *)msg + 0x904) = (void *)&car_rtsp_noop_completion_cb;
                (void)g_sym.HTTPClientSendMessage(client, msg);
                if (g_sym.CFRelease) {
                    g_sym.CFRelease(msg);
                }
            }
        }
        if (item && g_sym.CFRelease) g_sym.CFRelease(item);
        if (arr && g_sym.CFRelease) g_sym.CFRelease(arr);
        if (req && g_sym.CFRelease) g_sym.CFRelease(req);
    }
    free(job);
}

static void send_car_rtsp_teardown_111(const char *alt_uuid) {
    teardown_111_job_t *job = (teardown_111_job_t *)calloc(1, sizeof(teardown_111_job_t));
    if (!job) {
        return;
    }
    if (alt_uuid && alt_uuid[0] != '\0') {
        snprintf(job->alt_uuid, sizeof(job->alt_uuid), "%s", alt_uuid);
    }
    void *ap_queue = (g_sym.gAirPlayQueue_ptr != NULL) ? *g_sym.gAirPlayQueue_ptr : NULL;
    if (g_sym.dispatch_async_f && is_dispatch_queue_live(ap_queue)) {
        g_sym.dispatch_async_f(ap_queue, job, &car_rtsp_teardown_111_on_queue_cb);
    } else {
        car_rtsp_teardown_111_on_queue_cb(job);
    }
}

static int read_exact_with_watchdog(altscreen_relay_t *r, int fd, uint8_t *buf, size_t len, int is_frame_hdr) {
    size_t got = 0;
    int idle_quanta = 0;
    int quantum_ms = (r->stall_quantum_ms > 0) ? r->stall_quantum_ms : ALTSCREEN_DEFAULT_STALL_QUANTUM_MS;
    int max_quanta = (r->max_idle_quanta > 0) ? r->max_idle_quanta : ALTSCREEN_MAX_IDLE_QUANTA;

    while (got < len) {
        struct pollfd pfds[2];
        pfds[0].fd = fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = r->stop_pipe_rd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int rc = poll(pfds, 2, quantum_ms);
        if (rc < 0) {
            if (*__errno_location() == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            idle_quanta++;
            if (got > 0) {
                /* Mid-header or mid-NALU partial frame stalled across 2 quanta -> wedged TCP stream! */
                if (idle_quanta >= 2) {
                    r->stalled_abort = 1;
                    bridge_log("[link2] mid-frame partial read stalled; triggering streamType=111 watchdog abort");
                    return -1;
                }
                continue;
            }
            if (is_frame_hdr) {
                if (idle_quanta == 1) {
                    if (!__atomic_load_n(&r->closing, __ATOMIC_ACQUIRE)) {
                        r->keyframe_pokes++;
                        request_altscreen_keyframe_cmd(r->session, r->alt_uuid);
                        if (r->seen_idr && r->zoom_sent_steps != r->zoom_target_steps) {
                            send_cluster_hid_zoom_step(r);
                        }
                    }
                } else if (idle_quanta >= max_quanta) {
                    r->stalled_abort = 1;
                    bridge_log("[link2] streamType=111 idle past watchdog threshold; tearing down secondary stream");
                    return -1;
                }
            }
            continue;
        }
        idle_quanta = 0;
        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            return -1;
        }
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = read(fd, buf + got, len - got);
            if (n <= 0) {
                return -1;
            }
            got += (size_t)n;
        }
    }
    return 0;
}

static uint32_t load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void *altscreen_relay_thread_main(void *arg) {
    altscreen_relay_t *r = (altscreen_relay_t *)arg;
    int client_fd = -1;

    /* Wait for iPhone secondary screen connection on r->listen_fd or teardown signal */
    struct pollfd apf[2];
    apf[0].fd = r->listen_fd;
    apf[0].events = POLLIN;
    apf[0].revents = 0;
    apf[1].fd = r->stop_pipe_rd;
    apf[1].events = POLLIN;
    apf[1].revents = 0;

    int prc;
    do {
        prc = poll(apf, 2, 10000);
    } while (prc < 0 && *__errno_location() == EINTR);

    if (prc <= 0 || (apf[1].revents & (POLLIN | POLLHUP)) || !(apf[0].revents & POLLIN)) {
        bridge_log("[link2] relay exit before iPhone accept (timeout or teardown)");
        return NULL;
    }

    client_fd = accept(r->listen_fd, NULL, NULL);
    if (client_fd < 0) {
        return NULL;
    }
    int one = 1;
    int rcvbuf = ALTSCREEN_STREAM_SOCKBUF_BYTES; /* Right-sized 256 KiB (>20 640x384 frames) for 64MB SoC */
    (void)setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    (void)setsockopt(client_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    bridge_log("[link2] iPhone connected to streamType=111 relay listener");

    /* Zero-copy contiguous [128B header | payload] buffer: decrypts & re-encrypts in-place at frame_buf+128
     * (64B-aligned) and transmits in 1 single send() syscall with 0 user-space memcpy bytes. */
    size_t cap = ALTSCREEN_INITIAL_FRAME_PAYLOAD_CAP;
    uint8_t *frame_buf = (uint8_t *)malloc(128U + cap);
    int sent_coldstart_kf_poke = 0;
    uint32_t pframes_without_idr = 0;

    while (frame_buf != NULL) {
        if (read_exact_with_watchdog(r, client_fd, frame_buf, 128U, 1) != 0) {
            break;
        }
        uint32_t payload_len = load_le32(frame_buf);
        uint8_t opcode = frame_buf[4];
        if (payload_len > (4U * 1024U * 1024U)) {
            bridge_log("[link2] dropping oversized streamType=111 frame (>4MiB)");
            break;
        }
        if (payload_len > cap) {
            uint8_t *nb = (uint8_t *)malloc(128U + (size_t)payload_len);
            if (!nb) {
                break;
            }
            memcpy(nb, frame_buf, 128U);
            free(frame_buf);
            frame_buf = nb;
            cap = (size_t)payload_len;
        }
        uint8_t *hdr = frame_buf;
        uint8_t *buf = frame_buf + 128U;
        if (payload_len > 0 && read_exact_with_watchdog(r, client_fd, buf, payload_len, 0) != 0) {
            break;
        }

        /* Verified at libAirPlay.so AirPlayReceiverSessionScreen_ProcessFrames@0x1b7f8:
         * opcode == 4 is an internal AirPlay screen no-op absorbed locally (never sent to vehicle). */
        if (opcode == 4U) {
            r->relayed_frames++;
            continue;
        }

        uint32_t out_len = payload_len;
        if (opcode == 0) {
            /* Encrypted AVCC H.264 video frame */
            if (r->use_chacha) {
                if (payload_len < 16) {
                    r->auth_drops++;
                    break;
                }
                out_len = payload_len - 16U;
                uint8_t nonce_le[8];
                uint64_t nval = r->iphone_chacha_nonce++;
                for (int i = 0; i < 8; i++) {
                    nonce_le[i] = (uint8_t)((nval >> (i * 8)) & 0xFFU);
                }
                chacha_poly_ctx_t cctx;
                int32_t verr = 0;
                uint8_t tag_copy[16];
                memcpy(tag_copy, buf + out_len, 16);

                g_sym.chacha20_poly1305_init_64x64(&cctx, r->iphone_chacha_key, nonce_le);
                /* CRITICAL: AAD is the original 128-byte header BEFORE stripping 16 tag bytes.
                 * Verified at libCoreUtils.so chacha20_update@0x3944c & chacha20_final@0x39548
                 * (and libAirPlay.so AirPlayReceiverSessionScreen_ProcessFrames@0x1ba6c..0x1baac):
                 * chacha20_poly1305_decrypt writes ONLY full 64-byte blocks (out_len & ~63) to buf
                 * and buffers the remaining (out_len & 63) tail bytes inside cctx, returning dec_n;
                 * chacha20_poly1305_verify flushes those buffered tail bytes to (buf + dec_n) and
                 * returns fin_n. Passing (buf + out_len) would leave tail bytes undecrypted and overrun buf! */
                g_sym.chacha20_poly1305_add_aad(&cctx, hdr, 128);
                size_t dec_n = 0;
                if (out_len > 0) {
                    dec_n = g_sym.chacha20_poly1305_decrypt(&cctx, buf, out_len, buf);
                }
                size_t fin_n = g_sym.chacha20_poly1305_verify(&cctx, buf + dec_n, tag_copy, &verr);
                if (verr != 0 || (dec_n + fin_n) != (size_t)out_len) {
                    r->auth_drops++;
                    bridge_log("[link2] ChaCha20-Poly1305 tag/length mismatch on streamType=111");
                    break;
                }
                store_le32(hdr, out_len);
            } else if (out_len > 0) {
                g_sym.AES_CTR_Update(&r->iphone_aes, buf, out_len, buf);
            }

            /* Prevent Lysview OMX VCP3 Root Cause B (25s P-frame starvation with 0 ready/0 drawn):
             * if 12 consecutive non-IDR P-frames arrive before the first IDR (nal_type==5), poke forceKeyFrame. */
            if (!r->seen_idr && out_len >= 5U) {
                if (avcc_payload_contains_idr(buf, out_len)) {
                    r->seen_idr = 1;
                    pframes_without_idr = 0;
                } else if (++pframes_without_idr >= 12U) {
                    pframes_without_idr = 0;
                    if (!__atomic_load_n(&r->closing, __ATOMIC_ACQUIRE)) {
                        r->keyframe_pokes++;
                        request_altscreen_keyframe_cmd(r->session, r->alt_uuid);
                        bridge_log("[link2] 12 initial non-IDR P-frames on 111; poked proactive forceKeyFrame");
                    }
                }
            }

            if (!r->sink_only_mode && r->car_fd >= 0 && out_len > 0) {
                g_sym.AES_CTR_Update(&r->car_aes, buf, out_len, buf);
            }
        }

        if (!r->sink_only_mode && r->car_fd >= 0) {
            if (send_nosig_all(r->car_fd, frame_buf, 128U + (size_t)out_len) != 0) {
                bridge_log("[link2] vehicle usb0 secondary stream write failed");
                break;
            }
        }
        r->relayed_frames++;
        if (opcode == 0 && r->seen_idr) {
            r->post_idr_video_frames++;
            /* Drive cluster map toward dynamic street/junction target scale (Zoom In 0x022D or Zoom Out 0x022E) */
            if (r->zoom_sent_steps != r->zoom_target_steps &&
                (r->post_idr_video_frames == 2U || r->post_idr_video_frames == 8U ||
                 (r->post_idr_video_frames > 8U && (r->post_idr_video_frames % 6U) == 0U))) {
                send_cluster_hid_zoom_step(r);
            }
        }
        /* Cold-start late-attach guard: poke one follow-up IDR at ~1.0s (30 video frames) in case the
         * initial t=0ms iPhone IDR arrived before the vehicle's OMX VCP3 cluster decoder finished attaching. */
        if (!sent_coldstart_kf_poke && opcode == 0 && r->relayed_frames >= 30U &&
            !__atomic_load_n(&r->closing, __ATOMIC_ACQUIRE)) {
            sent_coldstart_kf_poke = 1;
            r->keyframe_pokes++;
            request_altscreen_keyframe_cmd(r->session, r->alt_uuid);
            bridge_log("[link2] poked 1s cold-start follow-up forceKeyFrame for vehicle cluster decoder");
        }
    }

    if (frame_buf) {
        free(frame_buf);
    }
    close(client_fd);

    /* If terminated due to mid-stream stall watchdog while still the active relay, notify vehicle cleanly */
    if (r->stalled_abort && !r->sink_only_mode) {
        int should_notify_car = 0;
        uint32_t wd_count = 0;
        char uuid_copy[96];
        pthread_mutex_lock(&g_relay_lock);
        if (g_active_relay == r && !r->closing && r->car_fd >= 0) {
            (void)shutdown(r->car_fd, SHUT_RDWR);
            close(r->car_fd);
            r->car_fd = -1;
            r->watchdog_sent_teardown = 1;
            memcpy(uuid_copy, r->alt_uuid, sizeof(uuid_copy));
            wd_count = ++g_watchdog_teardowns;
            should_notify_car = 1;
        }
        pthread_mutex_unlock(&g_relay_lock);
        if (should_notify_car) {
            char wlog[160];
            snprintf(
                wlog,
                sizeof(wlog),
                "[link2] streamType=111 watchdog sent vehicle RTSP TEARDOWN (count=%u, pokes=%u)",
                (unsigned int)wd_count,
                (unsigned int)r->keyframe_pokes);
            bridge_log(wlog);
            send_car_rtsp_teardown_111(uuid_copy);
        }
    }
    bridge_log("[link2] streamType=111 relay loop terminated cleanly");
    return NULL;
}

/* Always called AFTER detaching `r` from `g_active_relay` and releasing `g_relay_lock` (never lock-joins!) */
static void destroy_altscreen_relay(altscreen_relay_t *r, int send_car_teardown) {
    if (!r) {
        return;
    }
    if (r->stop_pipe_wr >= 0) {
        uint8_t b = 1;
        (void)write(r->stop_pipe_wr, &b, 1);
    }
    if (r->listen_fd >= 0) {
        (void)shutdown(r->listen_fd, SHUT_RDWR);
    }
    pthread_mutex_lock(&g_relay_lock);
    int car_fd_snapshot = r->car_fd;
    pthread_mutex_unlock(&g_relay_lock);
    if (car_fd_snapshot >= 0) {
        (void)shutdown(car_fd_snapshot, SHUT_RDWR);
    }
    if (r->thread_running) {
        pthread_join(r->thread, NULL);
        r->thread_running = 0;
    }
    if (r->listen_fd >= 0) {
        close(r->listen_fd);
        r->listen_fd = -1;
    }
    if (r->car_fd >= 0) {
        close(r->car_fd);
        r->car_fd = -1;
    }
    if (r->stop_pipe_rd >= 0) {
        close(r->stop_pipe_rd);
        r->stop_pipe_rd = -1;
    }
    if (r->stop_pipe_wr >= 0) {
        close(r->stop_pipe_wr);
        r->stop_pipe_wr = -1;
    }
    if (!r->use_chacha && g_sym.AES_CTR_Final) {
        g_sym.AES_CTR_Final(&r->iphone_aes);
    }
    if (!r->sink_only_mode && g_sym.AES_CTR_Final) {
        g_sym.AES_CTR_Final(&r->car_aes);
    }
    if (send_car_teardown && !r->sink_only_mode && !r->watchdog_sent_teardown) {
        send_car_rtsp_teardown_111(r->alt_uuid);
    }
    free(r);
}

static int open_dualstack_listener(uint16_t *out_port) {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    int is_v6 = 1;
    if (fd < 0) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        is_v6 = 0;
    }
    if (fd < 0) {
        return -1;
    }
    int one = 1;
    int zero = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (is_v6) {
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        if (bind(fd, (const struct sockaddr *)&sin6, sizeof(sin6)) != 0 || listen(fd, 2) != 0) {
            close(fd);
            return -1;
        }
        uint32_t alen = sizeof(sin6);
        if (getsockname(fd, (struct sockaddr *)&sin6, &alen) != 0) {
            close(fd);
            return -1;
        }
        *out_port = ntohs(sin6.sin6_port);
    } else {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        if (bind(fd, (const struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(fd, 2) != 0) {
            close(fd);
            return -1;
        }
        uint32_t alen = sizeof(sin);
        if (getsockname(fd, (struct sockaddr *)&sin, &alen) != 0) {
            close(fd);
            return -1;
        }
        *out_port = ntohs(sin.sin_port);
    }
    return fd;
}

static int32_t setup_single_altscreen_stream(
    void *inSession,
    CFDictionaryRef stream111_dict,
    uint16_t *out_listen_port
) {
    int32_t err = 0;
    uint64_t iphone_cid = (uint64_t)dict_get_i64_cstr_key(stream111_dict, "streamConnectionID", &err);
    if (err != 0) {
        return kParamErr;
    }

    pthread_mutex_lock(&g_lifecycle_lock);
    altscreen_relay_t *prev = NULL;
    pthread_mutex_lock(&g_relay_lock);
    if (g_active_relay != NULL) {
        prev = g_active_relay;
        __atomic_store_n(&prev->closing, 1, __ATOMIC_RELEASE);
        g_active_relay = NULL;
    }
    uint64_t next_gen = ++g_relay_generation;
    pthread_mutex_unlock(&g_relay_lock);
    if (prev != NULL) {
        destroy_altscreen_relay(prev, 1);
    }

    altscreen_relay_t *r = (altscreen_relay_t *)calloc(1, sizeof(altscreen_relay_t));
    if (!r) {
        pthread_mutex_unlock(&g_lifecycle_lock);
        return kParamErr;
    }
    r->generation = next_gen;
    r->session = inSession;
    r->listen_fd = -1;
    r->car_fd = -1;
    r->stop_pipe_rd = -1;
    r->stop_pipe_wr = -1;
    r->stall_quantum_ms = ALTSCREEN_DEFAULT_STALL_QUANTUM_MS;
    r->max_idle_quanta = ALTSCREEN_MAX_IDLE_QUANTA;
    r->zoom_target_steps = cluster_zoom_target_steps();

    pthread_mutex_lock(&g_state_lock);
    memcpy(r->alt_uuid, g_car_alt_uuid, sizeof(r->alt_uuid));
    pthread_mutex_unlock(&g_state_lock);

    if (g_sym.CFDictionaryGetCString) {
        CFStringRef uk = make_cfstr("uuid");
        if (uk) {
            int32_t uerr = 0;
            char ubuf[96];
            ubuf[0] = '\0';
            g_sym.CFDictionaryGetCString(stream111_dict, uk, ubuf, sizeof(ubuf), &uerr);
            if (uerr == 0 && ubuf[0] != '\0') {
                memcpy(r->alt_uuid, ubuf, sizeof(r->alt_uuid));
                r->alt_uuid[sizeof(r->alt_uuid) - 1] = '\0';
            }
            g_sym.CFRelease(uk);
        }
    }

    /* 1. Derive iPhone -> Box decryption key (verified offsets +0x3EC pairingSession, +0x200 base AES key) */
    void *pairing = *(void **)((uint8_t *)inSession + 0x3ECU);
    if (pairing != NULL && g_sym.PairingSessionDeriveKey && g_sym.chacha20_poly1305_init_64x64) {
        char salt[64];
        int slen = snprintf(salt, sizeof(salt), "DataStream-Salt%llu", (unsigned long long)iphone_cid);
        static const char kInfo[] = "DataStream-Output-Encryption-Key";
        if (slen <= 0 ||
            g_sym.PairingSessionDeriveKey(
                pairing, salt, (size_t)slen, kInfo, sizeof(kInfo) - 1U, 32U, r->iphone_chacha_key) != 0) {
            free(r);
            pthread_mutex_unlock(&g_lifecycle_lock);
            return kParamErr;
        }
        r->use_chacha = 1;
        r->iphone_chacha_nonce = 0;
    } else if (g_sym.AirPlay_DeriveAESKeySHA512ForScreen && g_sym.AES_CTR_Init) {
        uint8_t k16[16];
        uint8_t iv16[16];
        g_sym.AirPlay_DeriveAESKeySHA512ForScreen((const uint8_t *)inSession + 0x200U, 16U, iphone_cid, k16, iv16);
        g_sym.AES_CTR_Init(&r->iphone_aes, k16, iv16);
        r->use_chacha = 0;
    } else {
        free(r);
        pthread_mutex_unlock(&g_lifecycle_lock);
        return kUnsupportedErr;
    }

    /* 2. Negotiate Box -> Vehicle RTSP SETUP (type=111) over usb0 (or bench sink mode) */
    r->car_conn_id = iphone_cid ^ 0xA175C2EEULL;
    if (force_sink_enabled()) {
        r->sink_only_mode = 1;
    } else {
        CFMutableDictionaryRef car_req = g_sym.CFDictionaryCreateMutable(
            NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
        CFMutableArrayRef car_streams = g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
        CFMutableDictionaryRef car_s0 = g_sym.CFDictionaryCreateMutable(
            NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
        if (!car_req || !car_streams || !car_s0) {
            if (car_s0) g_sym.CFRelease(car_s0);
            if (car_streams) g_sym.CFRelease(car_streams);
            if (car_req) g_sym.CFRelease(car_req);
            free(r);
            pthread_mutex_unlock(&g_lifecycle_lock);
            return kParamErr;
        }
        dict_set_i64_cstr_key(car_s0, "type", 111);
        dict_set_i64_cstr_key(car_s0, "streamConnectionID", (int64_t)r->car_conn_id);
        dict_set_str_cstr_key(car_s0, "uuid", r->alt_uuid);
        dict_set_i64_cstr_key(car_s0, "latencyMs", 25);
        g_sym.CFArrayAppendValue(car_streams, car_s0);
        dict_set_val_cstr_key(car_req, "streams", car_streams);
        g_sym.CFRelease(car_s0);
        g_sym.CFRelease(car_streams);

        CFDictionaryRef car_resp = NULL;
        int32_t c_rc = send_car_rtsp_plist_sync("SETUP", car_req, &car_resp);
        g_sym.CFRelease(car_req);
        if (c_rc != 0 || !car_resp) {
            if (car_resp) g_sym.CFRelease(car_resp);
            bridge_log("[link2] vehicle rejected streamType=111 RTSP SETUP; returning clean -6727");
            free(r);
            pthread_mutex_unlock(&g_lifecycle_lock);
            return kUnsupportedErr;
        }

        uint16_t car_data_port = 0;
        CFArrayRef r_streams = (CFArrayRef)dict_get_cstr_key(car_resp, "streams");
        if (r_streams && g_sym.CFArrayGetCount(r_streams) >= 1) {
            CFDictionaryRef rs0 = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex(r_streams, 0);
            int32_t perr = 0;
            int64_t dp = dict_get_i64_cstr_key(rs0, "dataPort", &perr);
            if (perr == 0 && dp > 0 && dp <= 65535) {
                car_data_port = (uint16_t)dp;
            }
        }
        g_sym.CFRelease(car_resp);

        if (car_data_port == 0 || derive_car_altscreen_aes_ctr(r->car_conn_id, &r->car_aes) != 0) {
            free(r);
            pthread_mutex_unlock(&g_lifecycle_lock);
            return kUnsupportedErr;
        }
        r->car_fd = connect_car_altscreen_tcp(car_data_port);
        if (r->car_fd < 0) {
            bridge_log("[link2] failed TCP connect to vehicle AltScreen dataPort");
            free(r);
            pthread_mutex_unlock(&g_lifecycle_lock);
            return kUnsupportedErr;
        }
    }

    /* 3. Open Wi-Fi listener for iPhone & spawn relay worker */
    int pfd[2] = {-1, -1};
    uint16_t lport = 0;
    int lfd = open_dualstack_listener(&lport);
    if (lfd < 0 || pipe(pfd) != 0) {
        if (lfd >= 0) close(lfd);
        destroy_altscreen_relay(r, 1);
        pthread_mutex_unlock(&g_lifecycle_lock);
        return kParamErr;
    }

    r->listen_fd = lfd;
    r->stop_pipe_rd = pfd[0];
    r->stop_pipe_wr = pfd[1];
    pthread_mutex_lock(&g_relay_lock);
    g_active_relay = r;
    pthread_mutex_unlock(&g_relay_lock);

    if (pthread_create(&r->thread, NULL, &altscreen_relay_thread_main, r) != 0) {
        pthread_mutex_lock(&g_relay_lock);
        if (g_active_relay == r) {
            g_active_relay = NULL;
        }
        r->closing = 1;
        pthread_mutex_unlock(&g_relay_lock);
        destroy_altscreen_relay(r, 1);
        pthread_mutex_unlock(&g_lifecycle_lock);
        return kParamErr;
    }
    r->thread_running = 1;
    *out_listen_port = lport;
    bridge_log("[link2] streamType=111 relay armed and listening for iPhone");
    pthread_mutex_unlock(&g_lifecycle_lock);
    return kNoErr;
}

/* Injects `"enabledFeatures": ["altScreen", "viewAreas"]` (or `["altScreen"]`) into `*outResp` on EVERY
 * successful (`rc == 0`) `AirPlayReceiverSessionSetup` call in `Tier 0` — covering Phase-1 session SETUP
 * (`streams == NULL`), Phase-2 non-111 SETUP (`100/101/102/110`), dedicated `111` SETUP, and mixed `110+111` SETUP.
 * Leaves `*outResp` 100% untouched stock whenever `tier >= 1` (single-screen fallback). */
static void inject_setup_resp_enabled_features_if_tier0(CFDictionaryRef *outResp) {
    if (!outResp || !g_sym.CFDictionaryCreateMutableCopy || !g_sym.CFDictionaryCreateMutable) {
        return;
    }
    int forced = force_altscreen_enabled();
    pthread_mutex_lock(&g_state_lock);
    int active_dual = g_has_dual_displays || forced;
    int tier = forced ? 0 : g_wireless_info_tier;
    int advertise_va = (g_car_alt_has_view_areas || (forced && !g_has_dual_displays));
    pthread_mutex_unlock(&g_state_lock);

    if (!active_dual || tier != 0) {
        return;
    }
    if (*outResp != NULL) {
        CFMutableDictionaryRef mut_resp = g_sym.CFDictionaryCreateMutableCopy(NULL, 0, *outResp);
        if (mut_resp) {
            merge_enabled_features_into_dict(mut_resp, advertise_va);
            if (g_sym.CFRelease) {
                g_sym.CFRelease(*outResp);
            }
            *outResp = mut_resp;
        }
    } else {
        CFMutableDictionaryRef mut_resp = g_sym.CFDictionaryCreateMutable(
            NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
        if (mut_resp) {
            merge_enabled_features_into_dict(mut_resp, advertise_va);
            *outResp = mut_resp;
        }
    }
}

static CFMutableDictionaryRef build_altscreen_setup_resp_item(CFDictionaryRef dict_111, uint16_t listen_port) {
    if (!g_sym.CFDictionaryCreateMutable) {
        return NULL;
    }
    CFMutableDictionaryRef r_item = g_sym.CFDictionaryCreateMutable(
        NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
    if (!r_item) {
        return NULL;
    }
    dict_set_i64_cstr_key(r_item, "type", 111);
    dict_set_i64_cstr_key(r_item, "dataPort", (int64_t)listen_port);
    dict_set_i64_cstr_key(r_item, "streamID", 111);
    char ubuf[96];
    if (dict_111 && dict_extract_uuid_cstr(dict_111, ubuf, sizeof(ubuf))) {
        dict_set_str_cstr_key(r_item, "uuid", ubuf);
    }
    return r_item;
}

static void latch_wireless_streams_tier_proven(void) {
    pthread_mutex_lock(&g_state_lock);
    g_wireless_info_awaiting_streams = 0;
    g_wireless_info_tier_proven = 1;
    pthread_mutex_unlock(&g_state_lock);
}

__attribute__((visibility("default")))
int32_t AirPlayReceiverSessionSetup(void *inSession, CFDictionaryRef inReq, CFDictionaryRef *outResp) {
    resolve_symbols_once();
    if (!g_sym.real_AirPlayReceiverSessionSetup) {
        return kUnsupportedErr;
    }
    if (!g_is_carplay_proxy || !inReq || !g_sym.CFArrayGetCount) {
        return g_sym.real_AirPlayReceiverSessionSetup(inSession, inReq, outResp);
    }

    CFArrayRef streams = (CFArrayRef)dict_get_cstr_key(inReq, "streams");
    if (!streams) {
        /* Phase-1 session SETUP (timingPort / eventPort): MUST also carry root enabledFeatures in Tier 0! */
        int32_t rc = g_sym.real_AirPlayReceiverSessionSetup(inSession, inReq, outResp);
        if (rc == 0) {
            inject_setup_resp_enabled_features_if_tier0(outResp);
        }
        return rc;
    }

    int32_t count = g_sym.CFArrayGetCount(streams);
    int32_t idx_111 = -1;
    CFDictionaryRef dict_111 = NULL;
    for (int32_t i = 0; i < count; i++) {
        CFDictionaryRef sdict = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex(streams, i);
        int32_t terr = 0;
        int64_t stype = dict_get_i64_cstr_key(sdict, "type", &terr);
        if (terr == 0 && stype == 111) {
            idx_111 = i;
            dict_111 = sdict;
            break;
        }
    }
    if (idx_111 < 0 || !dict_111) {
        int32_t rc = g_sym.real_AirPlayReceiverSessionSetup(inSession, inReq, outResp);
        if (rc == 0) {
            if (count > 0) {
                latch_wireless_streams_tier_proven();
            }
            inject_setup_resp_enabled_features_if_tier0(outResp);
        }
        return rc;
    }

    uint16_t listen_port = 0;
    if (count == 1) {
        /* Dedicated AltScreen SETUP request */
        int32_t rc = setup_single_altscreen_stream(inSession, dict_111, &listen_port);
        if (rc != 0) {
            return rc;
        }
        latch_wireless_streams_tier_proven();
        if (outResp && g_sym.CFDictionaryCreateMutable && g_sym.CFArrayCreateMutable) {
            CFMutableDictionaryRef resp = g_sym.CFDictionaryCreateMutable(
                NULL, 0, g_sym.kCFLDictionaryKeyCallBacksCFLTypes, g_sym.kCFLDictionaryValueCallBacksCFLTypes);
            CFMutableArrayRef r_arr = g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
            CFMutableDictionaryRef r_item = build_altscreen_setup_resp_item(dict_111, listen_port);
            if (resp && r_arr && r_item) {
                g_sym.CFArrayAppendValue(r_arr, r_item);
                dict_set_val_cstr_key(resp, "streams", r_arr);
                *outResp = resp;
            }
            if (r_item) g_sym.CFRelease(r_item);
            if (r_arr) g_sym.CFRelease(r_arr);
        }
        inject_setup_resp_enabled_features_if_tier0(outResp);
        return kNoErr;
    }

    /* Mixed streams SETUP (e.g. 110 + 111 in one plist): strip 111 for stock handler, then append 111 */
    CFMutableDictionaryRef filtered_req = g_sym.CFDictionaryCreateMutableCopy(NULL, 0, inReq);
    CFMutableArrayRef filtered_streams = g_sym.CFArrayCreateMutableCopy(NULL, 0, streams);
    if (!filtered_req || !filtered_streams || !g_sym.CFArrayRemoveValueAtIndex) {
        if (filtered_streams) g_sym.CFRelease(filtered_streams);
        if (filtered_req) g_sym.CFRelease(filtered_req);
        return g_sym.real_AirPlayReceiverSessionSetup(inSession, inReq, outResp);
    }
    g_sym.CFArrayRemoveValueAtIndex(filtered_streams, idx_111);
    dict_set_val_cstr_key(filtered_req, "streams", filtered_streams);
    g_sym.CFRelease(filtered_streams);

    CFDictionaryRef base_resp = NULL;
    int32_t base_rc = g_sym.real_AirPlayReceiverSessionSetup(inSession, filtered_req, &base_resp);
    g_sym.CFRelease(filtered_req);
    if (base_rc != 0) {
        if (outResp) *outResp = base_resp;
        return base_rc;
    }
    latch_wireless_streams_tier_proven();

    if (setup_single_altscreen_stream(inSession, dict_111, &listen_port) == 0 && base_resp) {
        CFMutableDictionaryRef mut_resp = g_sym.CFDictionaryCreateMutableCopy(NULL, 0, base_resp);
        CFArrayRef b_streams = (CFArrayRef)dict_get_cstr_key(base_resp, "streams");
        CFMutableArrayRef mut_streams = b_streams
            ? g_sym.CFArrayCreateMutableCopy(NULL, 0, b_streams)
            : g_sym.CFArrayCreateMutable(NULL, 0, g_sym.kCFLArrayCallBacksCFLTypes);
        CFMutableDictionaryRef r_item = build_altscreen_setup_resp_item(dict_111, listen_port);
        if (mut_resp && mut_streams && r_item) {
            g_sym.CFArrayAppendValue(mut_streams, r_item);
            dict_set_val_cstr_key(mut_resp, "streams", mut_streams);
            g_sym.CFRelease(base_resp);
            base_resp = mut_resp;
            mut_resp = NULL;
        }
        if (r_item) g_sym.CFRelease(r_item);
        if (mut_streams) g_sym.CFRelease(mut_streams);
        if (mut_resp) g_sym.CFRelease(mut_resp);
    }
    if (outResp) {
        *outResp = base_resp;
        inject_setup_resp_enabled_features_if_tier0(outResp);
    } else if (base_resp) {
        g_sym.CFRelease(base_resp);
    }
    return kNoErr;
}

static void teardown_matching_session_relay(void *inSession) {
    pthread_mutex_lock(&g_lifecycle_lock);
    altscreen_relay_t *cur = NULL;
    pthread_mutex_lock(&g_relay_lock);
    if (g_active_relay != NULL && (inSession == NULL || g_active_relay->session == inSession)) {
        cur = g_active_relay;
        __atomic_store_n(&cur->closing, 1, __ATOMIC_RELEASE);
        g_active_relay = NULL;
    } else if (g_active_relay != NULL) {
        bridge_log("[link2] ignored stale-session TEARDOWN to protect active streamType=111 session");
    }
    pthread_mutex_unlock(&g_relay_lock);
    if (cur != NULL) {
        destroy_altscreen_relay(cur, 1);
    }
    pthread_mutex_unlock(&g_lifecycle_lock);
}

__attribute__((visibility("default")))
int32_t AirPlayReceiverSessionTearDown(
    void *inSession,
    CFDictionaryRef inReq,
    int32_t inReason,
    uint8_t *outDone
) {
    resolve_symbols_once();
    if (!g_sym.real_AirPlayReceiverSessionTearDown) {
        return kUnsupportedErr;
    }
    if (!g_is_carplay_proxy) {
        return g_sym.real_AirPlayReceiverSessionTearDown(inSession, inReq, inReason, outDone);
    }

    CFArrayRef streams = (inReq != NULL) ? (CFArrayRef)dict_get_cstr_key(inReq, "streams") : NULL;
    if (inReq == NULL || !streams || !g_sym.CFArrayGetCount) {
        /* Full session teardown (guarded by inSession identity so stale sessions never clobber live iPhone link!) */
        int is_stale_other_session = 0;
        pthread_mutex_lock(&g_relay_lock);
        if (g_active_relay != NULL && inSession != NULL && g_active_relay->session != inSession) {
            is_stale_other_session = 1;
        }
        pthread_mutex_unlock(&g_relay_lock);
        teardown_matching_session_relay(inSession);
        if (!is_stale_other_session) {
            int escalated_to = -1;
            pthread_mutex_lock(&g_state_lock);
            g_iphone_iap2_link = NULL;
            g_iphone_iap2_identified = 0;
            if (g_wireless_info_awaiting_streams && !g_wireless_info_tier_proven) {
                g_wireless_info_awaiting_streams = 0;
                if (g_wireless_info_tier < 1) {
                    g_wireless_info_tier = 1;
                    escalated_to = g_wireless_info_tier;
                }
            }
            pthread_mutex_unlock(&g_state_lock);
            if (escalated_to >= 0) {
                char tlog[160];
                snprintf(
                    tlog,
                    sizeof(tlog),
                    "[link1] wireless session aborted after /info before SETUP(streams); advancing profile tier -> %d",
                    escalated_to);
                bridge_log(tlog);
            }
        }
        return g_sym.real_AirPlayReceiverSessionTearDown(inSession, inReq, inReason, outDone);
    }

    int32_t count = g_sym.CFArrayGetCount(streams);
    int32_t idx_111 = -1;
    for (int32_t i = 0; i < count; i++) {
        CFDictionaryRef sdict = (CFDictionaryRef)g_sym.CFArrayGetValueAtIndex(streams, i);
        int32_t terr = 0;
        if (dict_get_i64_cstr_key(sdict, "type", &terr) == 111 && terr == 0) {
            idx_111 = i;
            break;
        }
    }
    if (idx_111 < 0) {
        return g_sym.real_AirPlayReceiverSessionTearDown(inSession, inReq, inReason, outDone);
    }

    teardown_matching_session_relay(inSession);
    bridge_log("[link2] tore down streamType=111 relay cleanly");

    if (count == 1) {
        if (outDone) {
            *outDone = 0;
        }
        return kNoErr;
    }

    CFMutableDictionaryRef filtered_req = g_sym.CFDictionaryCreateMutableCopy(NULL, 0, inReq);
    CFMutableArrayRef filtered_streams = g_sym.CFArrayCreateMutableCopy(NULL, 0, streams);
    if (!filtered_req || !filtered_streams || !g_sym.CFArrayRemoveValueAtIndex) {
        if (filtered_streams) g_sym.CFRelease(filtered_streams);
        if (filtered_req) g_sym.CFRelease(filtered_req);
        return g_sym.real_AirPlayReceiverSessionTearDown(inSession, inReq, inReason, outDone);
    }
    g_sym.CFArrayRemoveValueAtIndex(filtered_streams, idx_111);
    dict_set_val_cstr_key(filtered_req, "streams", filtered_streams);
    g_sym.CFRelease(filtered_streams);

    int32_t rc = g_sym.real_AirPlayReceiverSessionTearDown(inSession, filtered_req, inReason, outDone);
    g_sym.CFRelease(filtered_req);
    return rc;
}

__attribute__((visibility("default")))
int32_t AirPlayReceiverSessionForceKeyFrame(
    void *inSession,
    void *inCompletion,
    void *inContext
) {
    resolve_symbols_once();
    int32_t rc = kUnsupportedErr;
    if (g_sym.real_AirPlayReceiverSessionForceKeyFrame) {
        rc = g_sym.real_AirPlayReceiverSessionForceKeyFrame(inSession, inCompletion, inContext);
    }
    if (g_is_carplay_proxy && inSession != NULL) {
        char uuid_copy[96];
        int has_alt = 0;
        uint32_t pokes_snap = 0;
        pthread_mutex_lock(&g_relay_lock);
        if (g_active_relay != NULL && g_active_relay->session == inSession) {
            memcpy(uuid_copy, g_active_relay->alt_uuid, sizeof(uuid_copy));
            pokes_snap = ++g_active_relay->keyframe_pokes;
            has_alt = 1;
        }
        pthread_mutex_unlock(&g_relay_lock);
        if (has_alt) {
            request_altscreen_keyframe_cmd(inSession, uuid_copy);
            if (pokes_snap == 1U || (pokes_snap & 31U) == 0U) {
                bridge_log("[link4] forwarded forceKeyFrame with displays[1].uuid for AltScreen (111)");
            }
        }
    }
    return rc;
}

/* =========================================================================
 * LINK 3: iAP2 0x1D01 RouteGuidance (0x001E / Param 29) + 0x5200..0x5204 Bridge,
 *         Instant 0x1D03 Rollback Shield, Dynamic Breathing Zoom & S90TBT1 UDP
 * ========================================================================= */

_Static_assert(sizeof(s90_tbt1_packet_t) == 168U, "s90_tbt1_packet_t must be exact 168-byte packed wire layout");

static uint16_t load_be16(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static uint32_t bridge_crc32_ieee(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1U) ? (0xEDB88320U ^ (crc >> 1)) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFU;
}

static int is_route_guidance_msg(uint16_t msg_id) {
    return (msg_id >= 0x5200U && msg_id <= 0x5204U);
}

static int u16_list_contains_be(const uint8_t *buf, uint32_t byte_len, uint16_t target) {
    for (uint32_t off = 0; off + 2U <= byte_len; off += 2U) {
        if (load_be16(buf + off) == target) {
            return 1;
        }
    }
    return 0;
}

/* Synthesize Apple MFi iAP2 Parameter 0x001E (30 = RouteGuidanceDisplayComponent) TLV:
 *   - ComponentIdentifier = 0x0010 (16, disjoint from stock libiAP2Link IDs 1=HID, 2=BT, 3=VehInfo, 4=Loc);
 *   - Tier 0 (!minimal_only): Sub-params 0..4 (ID, Name, MaxManeuver/Road capacities = 64);
 *   - Tier 1 (minimal_only):  Sub-params 0..1 ONLY (mandatory ID + Name fallback on 0x1D03). */
static uint32_t build_synthetic_param30_rgi_tlv(uint8_t *out, uint32_t max_len, int minimal_only) {
    static const char kName[] = "Instrument Cluster";
    uint8_t sub[64];
    uint32_t sp = 0;
    /* Sub-param 0 (Required): ComponentIdentifier = 0x0010 */
    store_be16(sub + sp, 6U);
    store_be16(sub + sp + 2U, 0U);
    store_be16(sub + sp + 4U, 0x0010U);
    sp += 6U;
    /* Sub-param 1 (Required): Name (UTF-8 NUL-terminated) */
    uint16_t nlen = (uint16_t)(4U + sizeof(kName));
    store_be16(sub + sp, nlen);
    store_be16(sub + sp + 2U, 1U);
    memcpy(sub + sp + 4U, kName, sizeof(kName));
    sp += nlen;

    if (!minimal_only) {
        /* Sub-param 2: MaxRouteGuidanceManeuverStorageCapacity / RoadLen = 64 */
        store_be16(sub + sp, 6U);
        store_be16(sub + sp + 2U, 2U);
        store_be16(sub + sp + 4U, 64U);
        sp += 6U;
        /* Sub-param 3: MaxLaneGuidanceStorageCapacity / DestLen = 64 */
        store_be16(sub + sp, 6U);
        store_be16(sub + sp + 2U, 3U);
        store_be16(sub + sp + 4U, 64U);
        sp += 6U;
        /* Sub-param 4: MaxNameLength = 64 */
        store_be16(sub + sp, 6U);
        store_be16(sub + sp + 2U, 4U);
        store_be16(sub + sp + 4U, 64U);
        sp += 6U;
    }

    if (4U + sp > max_len) {
        return 0;
    }
    store_be16(out, (uint16_t)(4U + sp));
    store_be16(out + 2U, 0x001EU); /* Parameter 30 = RouteGuidanceDisplayComponent */
    memcpy(out + 4U, sub, sp);
    return 4U + sp;
}

static uint32_t build_patched_1d01_with_rgi(
    const uint8_t *payload,
    uint32_t payloadLen,
    uint32_t sent_mask,
    uint32_t recv_mask,
    const uint8_t *comp_tlv,
    uint32_t comp_len,
    uint8_t *out_buf,
    uint32_t out_cap
) {
    if (!payload || payloadLen < 6U || payloadLen + comp_len + 32U > out_cap) {
        return 0;
    }
    memcpy(out_buf, payload, 6U);
    uint32_t out_off = 6U;
    uint32_t in_off = 6U;
    int already_has_rg_comp = 0;

    while (in_off + 4U <= payloadLen) {
        uint16_t plen = load_be16(payload + in_off);
        uint16_t pid = load_be16(payload + in_off + 2U);
        if (plen < 4U || in_off + plen > payloadLen) {
            uint32_t rem = payloadLen - in_off;
            memcpy(out_buf + out_off, payload + in_off, rem);
            out_off += rem;
            break;
        }
        if (pid == 29U || pid == 30U) {
            already_has_rg_comp = 1;
            memcpy(out_buf + out_off, payload + in_off, plen);
            out_off += plen;
        } else if (pid == 6U || pid == 7U) {
            uint32_t mask = (pid == 6U) ? sent_mask : recv_mask;
            memcpy(out_buf + out_off, payload + in_off, plen);
            uint16_t new_plen = plen;
            for (uint16_t bit_idx = 0; bit_idx <= 4U; bit_idx++) {
                if ((mask & (1U << bit_idx)) != 0U) {
                    uint16_t m_id = (uint16_t)(0x5200U + bit_idx);
                    if (!u16_list_contains_be(payload + in_off + 4U, (uint32_t)(plen - 4U), m_id)) {
                        store_be16(out_buf + out_off + new_plen, m_id);
                        new_plen = (uint16_t)(new_plen + 2U);
                    }
                }
            }
            store_be16(out_buf + out_off, new_plen);
            out_off += new_plen;
        } else {
            memcpy(out_buf + out_off, payload + in_off, plen);
            out_off += plen;
        }
        in_off += plen;
    }

    if (!already_has_rg_comp && comp_len > 0) {
        memcpy(out_buf + out_off, comp_tlv, comp_len);
        out_off += comp_len;
    }
    if (out_off > 65535U) {
        return 0;
    }
    store_be16(out_buf + 2U, (uint16_t)out_off);
    return out_off;
}

static void copy_tlv_utf8_clean(char *dst, size_t dst_cap, const uint8_t *val, uint32_t vlen) {
    if (!dst || dst_cap == 0U) {
        return;
    }
    size_t n = 0U;
    while (n < (size_t)vlen && n + 1U < dst_cap && val[n] != 0U) {
        dst[n] = (char)val[n];
        n++;
    }
    dst[n] = '\0';
}

static uint32_t parse_distance_meters_from_text(const char *s) {
    if (!s || s[0] == '\0') {
        return 0U;
    }
    uint32_t whole = 0U;
    uint32_t frac_tenths = 0U;
    int seen_digit = 0;
    int after_dot = 0;
    size_t i = 0U;
    while (s[i] != '\0') {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            seen_digit = 1;
            if (!after_dot) {
                whole = whole * 10U + (uint32_t)(c - '0');
            } else if (after_dot == 1) {
                frac_tenths = (uint32_t)(c - '0');
                after_dot = 2;
            }
        } else if ((c == '.' || c == ',') && seen_digit && !after_dot) {
            after_dot = 1;
        } else if (seen_digit) {
            break;
        }
        i++;
    }
    if (!seen_digit) {
        return 0U;
    }
    while (s[i] == ' ') {
        i++;
    }
    /* Detect "km" / "公里" -> multiply by 1000 */
    if ((s[i] == 'k' || s[i] == 'K') && (s[i + 1U] == 'm' || s[i + 1U] == 'M')) {
        return whole * 1000U + frac_tenths * 100U;
    }
    if ((uint8_t)s[i] == 0xE5U && (uint8_t)s[i + 1U] == 0x85U && (uint8_t)s[i + 2U] == 0xACU) {
        return whole * 1000U + frac_tenths * 100U;
    }
    return whole;
}

static uint8_t angle_deg_to_lane_arrow_mask(int16_t deg) {
    int32_t a = (int32_t)deg;
    while (a > 180) a -= 360;
    while (a < -180) a += 360;
    if (a >= -15 && a <= 15) return S90_LANE_ARROW_STRAIGHT;
    if (a >= -65 && a < -15) return S90_LANE_ARROW_SLIGHT_LEFT;
    if (a > 15 && a <= 65) return S90_LANE_ARROW_SLIGHT_RIGHT;
    if (a >= -150 && a < -65) return S90_LANE_ARROW_LEFT;
    if (a > 65 && a <= 150) return S90_LANE_ARROW_RIGHT;
    return S90_LANE_ARROW_UTURN;
}

static void push_s90_tbt1_udp_to_vehicle(const s90_tbt1_packet_t *pkt) {
    if (!pkt) {
        return;
    }
    struct sockaddr_in6 peer6;
    memset(&peer6, 0, sizeof(peer6));
    int have_peer = 0;
    if (g_sym.HTTPClientGetPeerAddress && g_sym.gAirPlayClient_ptr && *g_sym.gAirPlayClient_ptr) {
        size_t peer_len = 0;
        if (g_sym.HTTPClientGetPeerAddress(*g_sym.gAirPlayClient_ptr, &peer6, sizeof(peer6), &peer_len) == 0 &&
            (peer6.sin6_family == AF_INET6 || peer6.sin6_family == AF_INET)) {
            have_peer = 1;
        }
    }
    int domain = (have_peer && peer6.sin6_family == AF_INET) ? AF_INET : AF_INET6;
    int ufd = socket(domain, SOCK_DGRAM, 0);
    if (ufd < 0) {
        return;
    }
    int connected_ok = 0;
    if (domain == AF_INET) {
        struct sockaddr_in sin4;
        memcpy(&sin4, &peer6, sizeof(sin4));
        sin4.sin_port = htons(S90_TBT1_UDP_PORT);
        if (connect(ufd, (const struct sockaddr *)&sin4, sizeof(sin4)) == 0) {
            connected_ok = 1;
        }
    } else {
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(S90_TBT1_UDP_PORT);
        if (have_peer) {
            memcpy(sin6.sin6_addr, peer6.sin6_addr, 16);
            sin6.sin6_scope_id = peer6.sin6_scope_id ? peer6.sin6_scope_id : if_nametoindex("usb0");
        } else {
            const uint8_t *peer_base = (g_sym.gPeerAddr_ptr != NULL)
                ? g_sym.gPeerAddr_ptr
                : (const uint8_t *)CARPLAYPROXY_CAR_SOCKADDR6_VA;
            memcpy(sin6.sin6_addr, peer_base + 8U, 16);
            sin6.sin6_scope_id = if_nametoindex("usb0");
        }
        if (connect(ufd, (const struct sockaddr *)&sin6, sizeof(sin6)) == 0) {
            connected_ok = 1;
        }
    }
    if (connected_ok) {
        (void)send(ufd, (const uint8_t *)pkt, sizeof(*pkt), MSG_DONTWAIT | MSG_NOSIGNAL);
    }
    close(ufd);
}

/* Compute dynamic breathing zoom target from live iAP2 RouteGuidance telemetry with deadband hysteresis:
 *   - Close-up junction / lane-split (`<= 280m` or `Prepare/Execute` or `lanes_showing`): `min(6, base + 1)`
 *   - Highway / long-stretch cruise (`>= 1800m` and `Continue` and `!lanes_showing`):    `max(1, base - 1)`
 *   - Standard urban approach (`380..1300m` or route inactive):                          `base`
 *   - Deadbands (`281..379m`, `1301..1799m`): retain current target to prevent zoom hunting. */
static int compute_breathing_zoom_target(
    int base_steps,
    int cur_target,
    const s90_tbt1_packet_t *tbt
) {
    if (base_steps <= 0 || !tbt) {
        return 0;
    }
    if (tbt->route_state != 1U) {
        return base_steps;
    }
    int close_up = base_steps + 1;
    if (close_up > ALTSCREEN_MAX_CLUSTER_ZOOM_STEPS) {
        close_up = ALTSCREEN_MAX_CLUSTER_ZOOM_STEPS;
    }
    int cruise_out = (base_steps > 1) ? (base_steps - 1) : 1;

    if ((tbt->maneuver_dist_m > 0U && tbt->maneuver_dist_m <= 280U) ||
        tbt->maneuver_state >= 2U ||
        (tbt->lanes_showing != 0U && tbt->lane_count >= 2U)) {
        return close_up;
    }
    if (tbt->maneuver_dist_m >= 1800U && tbt->maneuver_state == 0U && tbt->lanes_showing == 0U) {
        return cruise_out;
    }
    if (tbt->maneuver_dist_m >= 380U && tbt->maneuver_dist_m <= 1300U) {
        return base_steps;
    }
    return (cur_target > 0) ? cur_target : base_steps;
}

static void handle_iphone_route_guidance_telemetry(uint16_t msg_id, const uint8_t *pkt, uint32_t pkt_len) {
    if (!pkt || pkt_len < 6U) {
        return;
    }
    s90_tbt1_packet_t snap;
    int app_switched = 0;

    pthread_mutex_lock(&g_state_lock);
    if (g_tbt_pkt.magic != S90_TBT1_MAGIC) {
        memset(&g_tbt_pkt, 0, sizeof(g_tbt_pkt));
        g_tbt_pkt.magic = S90_TBT1_MAGIC;
        g_tbt_pkt.version = S90_TBT1_VERSION;
        g_tbt_pkt.payload_bytes = (uint16_t)sizeof(s90_tbt1_packet_t);
    }

    uint32_t off = 6U;
    if (msg_id == 0x5201U) {
        /* RouteGuidanceUpdate (0x5201) */
        while (off + 4U <= pkt_len) {
            uint16_t plen = load_be16(pkt + off);
            uint16_t pid = load_be16(pkt + off + 2U);
            if (plen < 4U || off + plen > pkt_len) break;
            const uint8_t *val = pkt + off + 4U;
            uint32_t vlen = (uint32_t)(plen - 4U);
            if (pid == 1U && vlen == 1U) {
                g_tbt_pkt.route_state = val[0];
                if (val[0] == 0U) {
                    g_tbt_pkt.lanes_showing = 0U;
                    g_tbt_pkt.lane_count = 0U;
                    g_tbt_pkt.maneuver_dist_m = 0U;
                    g_tbt_pkt.step_initial_dist_m = 0U;
                }
            } else if (pid == 2U && vlen == 1U) {
                g_tbt_pkt.maneuver_state = val[0];
            } else if (pid == 2U && vlen == 4U) {
                g_tbt_pkt.total_remain_m = load_be32(val);
            } else if (pid == 3U && vlen == 4U) {
                g_tbt_pkt.eta_remain_s = load_be32(val);
            } else if (pid == 3U && vlen >= 2U && val[vlen - 1U] == 0U) {
                copy_tlv_utf8_clean(g_tbt_pkt.current_road, sizeof(g_tbt_pkt.current_road), val, vlen);
            } else if (pid == 6U && vlen == 4U) {
                uint32_t dm = load_be32(val);
                g_tbt_pkt.maneuver_dist_m = dm;
                if (dm > g_tbt_pkt.step_initial_dist_m || g_tbt_pkt.step_initial_dist_m == 0U) {
                    g_tbt_pkt.step_initial_dist_m = dm;
                }
            } else if (pid == 7U && vlen >= 2U) {
                copy_tlv_utf8_clean(g_tbt_pkt.dist_text, sizeof(g_tbt_pkt.dist_text), val, vlen);
                if (g_tbt_pkt.maneuver_dist_m == 0U) {
                    uint32_t parsed_m = parse_distance_meters_from_text(g_tbt_pkt.dist_text);
                    if (parsed_m > 0U) {
                        g_tbt_pkt.maneuver_dist_m = parsed_m;
                        if (parsed_m > g_tbt_pkt.step_initial_dist_m) {
                            g_tbt_pkt.step_initial_dist_m = parsed_m;
                        }
                    }
                }
            } else if (pid == 9U && vlen == 4U) {
                g_tbt_pkt.total_remain_m = load_be32(val);
            } else if (pid == 14U && vlen == 4U) {
                g_tbt_pkt.eta_remain_s = load_be32(val);
            } else if (pid == 15U && vlen >= 2U && val[vlen - 1U] == 0U) {
                copy_tlv_utf8_clean(g_tbt_pkt.source_app, sizeof(g_tbt_pkt.source_app), val, vlen);
                if (g_tbt_pkt.source_app[0] != '\0' &&
                    strcmp(g_tbt_pkt.source_app, g_last_tbt_source_app) != 0) {
                    if (g_last_tbt_source_app[0] != '\0') {
                        app_switched = 1;
                    }
                    memcpy(g_last_tbt_source_app, g_tbt_pkt.source_app, sizeof(g_last_tbt_source_app));
                }
            } else if (pid == 18U && vlen == 1U) {
                g_tbt_pkt.lanes_showing = val[0];
            }
            off += plen;
        }
    } else if (msg_id == 0x5202U) {
        /* RouteGuidanceManeuverUpdate (0x5202) */
        while (off + 4U <= pkt_len) {
            uint16_t plen = load_be16(pkt + off);
            uint16_t pid = load_be16(pkt + off + 2U);
            if (plen < 4U || off + plen > pkt_len) break;
            const uint8_t *val = pkt + off + 4U;
            uint32_t vlen = (uint32_t)(plen - 4U);
            if (pid == 1U && vlen == 2U) {
                uint16_t midx = load_be16(val);
                if (midx != g_last_maneuver_index) {
                    g_last_maneuver_index = midx;
                    g_tbt_pkt.step_initial_dist_m = g_tbt_pkt.maneuver_dist_m;
                }
            } else if (pid == 2U && vlen >= 2U && g_tbt_pkt.next_road[0] == '\0') {
                copy_tlv_utf8_clean(g_tbt_pkt.next_road, sizeof(g_tbt_pkt.next_road), val, vlen);
            } else if (pid == 3U && vlen == 1U) {
                g_tbt_pkt.maneuver_type = val[0];
            } else if (pid == 4U && vlen == 1U) {
                g_tbt_pkt.maneuver_state = val[0];
            } else if (pid == 5U && vlen >= 2U) {
                copy_tlv_utf8_clean(g_tbt_pkt.next_road, sizeof(g_tbt_pkt.next_road), val, vlen);
            } else if (pid == 6U && vlen == 4U) {
                uint32_t dm = load_be32(val);
                g_tbt_pkt.maneuver_dist_m = dm;
                if (dm > g_tbt_pkt.step_initial_dist_m || g_tbt_pkt.step_initial_dist_m == 0U) {
                    g_tbt_pkt.step_initial_dist_m = dm;
                }
            } else if (pid == 8U && vlen == 2U) {
                g_tbt_pkt.turn_angle_deg = (int16_t)load_be16(val);
            } else if (pid == 9U && vlen == 1U) {
                g_tbt_pkt.driving_side = val[0];
            }
            off += plen;
        }
    } else if (msg_id == 0x5204U) {
        /* LaneGuidanceInformation (0x5204) */
        uint8_t lane_idx = 0U;
        memset(g_tbt_pkt.lane_status, 0, sizeof(g_tbt_pkt.lane_status));
        memset(g_tbt_pkt.lane_arrows, 0, sizeof(g_tbt_pkt.lane_arrows));
        while (off + 4U <= pkt_len) {
            uint16_t plen = load_be16(pkt + off);
            uint16_t pid = load_be16(pkt + off + 2U);
            if (plen < 4U || off + plen > pkt_len) break;
            const uint8_t *val = pkt + off + 4U;
            uint32_t vlen = (uint32_t)(plen - 4U);
            if (pid == 2U && lane_idx < S90_TBT1_MAX_LANES) {
                uint8_t l_status = 0U;
                uint8_t l_mask = 0U;
                uint32_t soff = 0U;
                while (soff + 4U <= vlen) {
                    uint16_t splen = load_be16(val + soff);
                    uint16_t spid = load_be16(val + soff + 2U);
                    if (splen < 4U || soff + splen > vlen) break;
                    const uint8_t *sval = val + soff + 4U;
                    uint32_t svlen = (uint32_t)(splen - 4U);
                    if (spid == 1U && svlen >= 1U) {
                        l_status = (svlen == 2U) ? (uint8_t)load_be16(sval) : sval[0];
                    } else if (spid == 2U && svlen >= 2U) {
                        for (uint32_t ao = 0U; ao + 2U <= svlen; ao += 2U) {
                            int16_t ang = (int16_t)load_be16(sval + ao);
                            if (ang != 1000) {
                                l_mask |= angle_deg_to_lane_arrow_mask(ang);
                            }
                        }
                    }
                    soff += splen;
                }
                if (l_mask == 0U) {
                    l_mask = S90_LANE_ARROW_STRAIGHT;
                }
                g_tbt_pkt.lane_status[lane_idx] = l_status;
                g_tbt_pkt.lane_arrows[lane_idx] = l_mask;
                lane_idx++;
            }
            off += plen;
        }
        g_tbt_pkt.lane_count = lane_idx;
        if (lane_idx > 0U) {
            g_tbt_pkt.lanes_showing = 1U;
        }
    }

    if (g_tbt_pkt.dist_text[0] == '\0' && g_tbt_pkt.maneuver_dist_m > 0U) {
        if (g_tbt_pkt.maneuver_dist_m >= 1000U) {
            snprintf(
                g_tbt_pkt.dist_text,
                sizeof(g_tbt_pkt.dist_text),
                "%u.%ukm",
                (unsigned int)(g_tbt_pkt.maneuver_dist_m / 1000U),
                (unsigned int)((g_tbt_pkt.maneuver_dist_m % 1000U) / 100U));
        } else {
            snprintf(g_tbt_pkt.dist_text, sizeof(g_tbt_pkt.dist_text), "%um", (unsigned int)g_tbt_pkt.maneuver_dist_m);
        }
    }

    g_tbt_pkt.seq++;
    g_tbt_pkt.crc32 = bridge_crc32_ieee((const uint8_t *)&g_tbt_pkt, sizeof(g_tbt_pkt) - 4U);
    snap = g_tbt_pkt;
    uint32_t pushed_snap = ++g_tbt_udp_pushed;
    pthread_mutex_unlock(&g_state_lock);

    /* 1. Push 168-byte S90TBT1 binary telemetry datagram to vehicle IHU (:55204 over usb0) */
    push_s90_tbt1_udp_to_vehicle(&snap);
    if (pushed_snap == 1U || (pushed_snap & 63U) == 0U) {
        char tlog[160];
        snprintf(
            tlog,
            sizeof(tlog),
            "[link3] pushed S90TBT1 telemetry seq=%u state=%u dist=%um lanes=%u",
            (unsigned int)snap.seq,
            (unsigned int)snap.route_state,
            (unsigned int)snap.maneuver_dist_m,
            (unsigned int)snap.lane_count);
        bridge_log(tlog);
    }

    /* 2. Adjust Dynamic Breathing Tactical Auto-Zoom on active streamType=111 relay */
    int base_zoom = cluster_zoom_target_steps();
    if (base_zoom > 0) {
        pthread_mutex_lock(&g_relay_lock);
        altscreen_relay_t *r = g_active_relay;
        if (r != NULL && !__atomic_load_n(&r->closing, __ATOMIC_ACQUIRE)) {
            if (app_switched) {
                r->zoom_sent_steps = 0;
            }
            int new_target = compute_breathing_zoom_target(base_zoom, r->zoom_target_steps, &snap);
            r->zoom_target_steps = new_target;
            if (r->seen_idr && r->zoom_sent_steps != r->zoom_target_steps) {
                send_cluster_hid_zoom_step(r);
            }
        }
        pthread_mutex_unlock(&g_relay_lock);
    }
}

static int is_carplay_wifi_1d01_payload(const uint8_t *pkt, uint32_t pkt_len) {
    /* Distinguish CarPlayIAP2Session Wi-Fi 0x1D01 (29 send msgs incl. 0x4154/0x5000)
     * from BluetoothIAP2Session RFCOMM 0x1D01 (1 send msg: 0x5703 Wi-Fi credentials only). */
    uint32_t off = 6U;
    while (off + 4U <= pkt_len) {
        uint16_t plen = load_be16(pkt + off);
        uint16_t pid = load_be16(pkt + off + 2U);
        if (plen < 4U || off + plen > pkt_len) {
            break;
        }
        if (pid == 6U) {
            uint32_t list_len = (uint32_t)(plen - 4U);
            if (u16_list_contains_be(pkt + off + 4U, list_len, 0x4154U) ||
                u16_list_contains_be(pkt + off + 4U, list_len, 0x5000U)) {
                return 1;
            }
        }
        off += plen;
    }
    return 0;
}

static void inspect_car_complete_iap2_message(const uint8_t *pkt, uint32_t pkt_len) {
    if (pkt_len < 6U || pkt[0] != 0x40U || pkt[1] != 0x40U) {
        return;
    }
    uint16_t msg_id = load_be16(pkt + 4);
    if (msg_id == 0x1D01U) {
        pthread_mutex_lock(&g_state_lock);
        g_car_param29_len = 0;
        g_car_rg_sent_mask = 0;
        g_car_rg_recv_mask = 0;
        g_car_has_route_guidance = 0;
        g_cached_car_5200_len = 0;
        uint32_t off = 6U;
        while (off + 4U <= pkt_len) {
            uint16_t plen = load_be16(pkt + off);
            uint16_t pid = load_be16(pkt + off + 2U);
            if (plen < 4U || off + plen > pkt_len) {
                break;
            }
            if (pid == 29U || pid == 30U) {
                if (g_car_param29_len + plen <= sizeof(g_car_param29_tlvs)) {
                    memcpy(g_car_param29_tlvs + g_car_param29_len, pkt + off, plen);
                    g_car_param29_len += plen;
                }
                g_car_has_route_guidance = 1;
            } else if (pid == 6U || pid == 7U) {
                for (uint16_t m = 0x5200U; m <= 0x5204U; m++) {
                    if (u16_list_contains_be(pkt + off + 4U, (uint32_t)(plen - 4U), m)) {
                        uint32_t bit = 1U << (m - 0x5200U);
                        if (pid == 6U) {
                            g_car_rg_sent_mask |= bit;
                        } else {
                            g_car_rg_recv_mask |= bit;
                        }
                        g_car_has_route_guidance = 1;
                    }
                }
            }
            off += plen;
        }
        uint32_t p29_snap = g_car_param29_len;
        uint32_t sm_snap = g_car_rg_sent_mask;
        uint32_t rm_snap = g_car_rg_recv_mask;
        int has_rg = g_car_has_route_guidance;
        pthread_mutex_unlock(&g_state_lock);
        if (has_rg) {
            char rg_log[160];
            snprintf(
                rg_log,
                sizeof(rg_log),
                "[link3] captured vehicle 0x1D01 RouteGuidance (comp_bytes=%u, sent_mask=0x%x, recv_mask=0x%x)",
                (unsigned int)p29_snap,
                (unsigned int)sm_snap,
                (unsigned int)rm_snap);
            bridge_log(rg_log);
        } else {
            bridge_log("[link3] vehicle 0x1D01 contained no RouteGuidance; box-side RGI originator armed");
        }
    } else if (is_route_guidance_msg(msg_id)) {
        /* Forward Car -> iPhone RouteGuidance control (e.g. 0x5200 Start / 0x5203 Stop).
         * Real-car app.log proves Volvo finishes USB iAP2 ~2.8s BEFORE Wi-Fi iPhone CPIAP finishes 0x1D01->0x1D02;
         * cache latest 0x5200 (cleared on 0x5203 / new car 0x1D01) and replay automatically upon iPhone 0x1D02! */
        void *ilink = NULL;
        uint8_t isess = 0;
        int ready_now = 0;
        int cached_early = 0;
        uint32_t fwd_snap = 0;
        pthread_mutex_lock(&g_state_lock);
        if (msg_id == 0x5200U && pkt_len <= sizeof(g_cached_car_5200_pkt)) {
            memcpy(g_cached_car_5200_pkt, pkt, pkt_len);
            g_cached_car_5200_len = pkt_len;
            cached_early = (g_iphone_iap2_link == NULL || !g_iphone_iap2_identified);
        } else if (msg_id == 0x5203U) {
            g_cached_car_5200_len = 0;
        }
        if (g_iphone_iap2_link != NULL && g_iphone_iap2_identified) {
            ilink = g_iphone_iap2_link;
            isess = g_iphone_ctrl_session;
            ready_now = 1;
            fwd_snap = ++g_car_520x_fwd_count;
        }
        pthread_mutex_unlock(&g_state_lock);
        if (ready_now && ilink && g_sym.real_iAP2LinkQueueSendData) {
            (void)g_sym.real_iAP2LinkQueueSendData(ilink, pkt, pkt_len, isess, NULL, NULL);
            if (fwd_snap == 1U || (fwd_snap & 31U) == 0U) {
                bridge_log("[link3] forwarded vehicle 0x520x RouteGuidance message to iPhone");
            }
        } else if (cached_early) {
            bridge_log("[link3] cached early vehicle 0x5200 StartRouteGuidanceUpdates awaiting Wi-Fi iPhone 0x1D02");
        }
    }
}

static uint8_t wrapped_car_iap2_recv_cb(void *link, uint8_t *data, uint32_t dataLen, uint8_t session) {
    uint8_t completed_local[1024];
    uint8_t *completed_heap = NULL;
    const uint8_t *inspect_ptr = NULL;
    uint32_t inspect_len = 0;

    pthread_mutex_lock(&g_state_lock);
    if (link != NULL) {
        g_car_iap2_link = link;
    }
    if (data && dataLen > 0) {
        if (dataLen >= 6U && data[0] == 0x40U && data[1] == 0x40U) {
            uint16_t total = load_be16(data + 2);
            if (total <= dataLen && total >= 6U) {
                inspect_ptr = data;
                inspect_len = total;
                if (g_car_reasm_expected > 0 && session == g_car_reasm_session) {
                    g_car_reasm_expected = 0;
                    g_car_reasm_have = 0;
                }
            } else if (total <= sizeof(g_car_reasm_buf) && total >= 6U) {
                memcpy(g_car_reasm_buf, data, dataLen);
                g_car_reasm_expected = total;
                g_car_reasm_have = dataLen;
                g_car_reasm_session = session;
            }
        } else if (g_car_reasm_expected > 0 && session == g_car_reasm_session) {
            if (g_car_reasm_have + dataLen <= g_car_reasm_expected) {
                memcpy(g_car_reasm_buf + g_car_reasm_have, data, dataLen);
                g_car_reasm_have += dataLen;
                if (g_car_reasm_have == g_car_reasm_expected) {
                    uint32_t clen = g_car_reasm_expected;
                    if (clen <= sizeof(completed_local)) {
                        memcpy(completed_local, g_car_reasm_buf, clen);
                        inspect_ptr = completed_local;
                        inspect_len = clen;
                    } else {
                        completed_heap = (uint8_t *)malloc(clen);
                        if (completed_heap) {
                            memcpy(completed_heap, g_car_reasm_buf, clen);
                            inspect_ptr = completed_heap;
                            inspect_len = clen;
                        }
                    }
                    g_car_reasm_expected = 0;
                    g_car_reasm_have = 0;
                }
            } else {
                g_car_reasm_expected = 0;
                g_car_reasm_have = 0;
            }
        }
    }
    pthread_mutex_unlock(&g_state_lock);

    if (inspect_ptr != NULL && inspect_len >= 6U) {
        inspect_car_complete_iap2_message(inspect_ptr, inspect_len);
    }
    if (completed_heap != NULL) {
        free(completed_heap);
    }
    return g_orig_car_iap2_recv ? g_orig_car_iap2_recv(link, data, dataLen, session) : 1U;
}

__attribute__((visibility("default")))
void *iAP2LinkRunLoopCreateDevice(
    void *synParam,
    void *context,
    void *sendPacketCb,
    void *signalSendBuffCb,
    void *recvDataCb,
    void *connectedCb,
    void *sendDetectCb,
    int8_t bValidateSYN,
    uint8_t maxPacketSentAtOnce,
    uint8_t *linkRLBuffer
) {
    resolve_symbols_once();
    if (!g_sym.real_iAP2LinkRunLoopCreateDevice) {
        return NULL;
    }
    /* CRITICAL FIX (proven by in-car app.log line 4414):
     * CarPlayProxy calls iAP2LinkRunLoopCreateDevice for TWO distinct links:
     *   1. createIAP2LinkRunLoop@0x32454 (ProxyIAP2 USB Host link to Vehicle): recvDataCb == iap2_dev_recv_data, context == NULL
     *   2. HIDIAPSession::startSession@0x48fcc (USB Device HID endpoint before Role Switch): recvDataCb != iap2_dev_recv_data, context != NULL
     * Wrapping HIDIAPSession overwrote g_orig_car_iap2_recv and misrouted Vehicle 0x1D01 into HIDIAP!
     * Strictly wrap ONLY ProxyIAP2's iap2_dev_recv_data callback. */
    int is_proxy_car_usb_cb = (g_sym.iap2_dev_recv_data != NULL)
        ? (recvDataCb == g_sym.iap2_dev_recv_data)
        : (context == NULL);
    if (g_is_carplay_proxy && recvDataCb != NULL && is_proxy_car_usb_cb) {
        pthread_mutex_lock(&g_state_lock);
        g_car_iap2_link = NULL;
        g_car_reasm_expected = 0;
        g_car_reasm_have = 0;
        g_cached_car_5200_len = 0;
        pthread_mutex_unlock(&g_state_lock);
        g_orig_car_iap2_recv = (iap2_car_recv_cb_t)recvDataCb;
        recvDataCb = (void *)&wrapped_car_iap2_recv_cb;
        bridge_log("[link3] wrapped ProxyIAP2 iap2_dev_recv_data (HIDIAPSession left untouched)");
    }
    return g_sym.real_iAP2LinkRunLoopCreateDevice(
        synParam, context, sendPacketCb, signalSendBuffCb,
        recvDataCb, connectedCb, sendDetectCb,
        bValidateSYN, maxPacketSentAtOnce, linkRLBuffer);
}

__attribute__((visibility("default")))
int32_t _Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(
    void *link,
    uint8_t *data,
    uint32_t dataLen,
    uint8_t session
) {
    resolve_symbols_once();
    if (!g_sym.real_iAP2LinkDataReadyCommon) {
        return 0;
    }
    if (g_is_carplay_proxy && data && dataLen >= 6U && data[0] == 0x40U && data[1] == 0x40U) {
        uint16_t msg_id = load_be16(data + 4);
        if (msg_id == 0x1D03U) {
            /* Two-Tier 0x1D03 (IdentificationRejected) Instant Same-Link Rollback Shield:
             *   tier 0 -> tier 1: retry minimal mandatory-only 0x001E (ComponentID + Name);
             *   tier 1 -> tier 2: immediately resend 100% unmodified stock 0x1D01 on the same link!
             * Absorbs 0x1D03 (return 1) so stock libiAP2Link.so@0x12efc never resets MFi auth. */
            uint8_t retry_buf[1280];
            uint32_t retry_len = 0U;
            uint8_t retry_sess = session;
            int next_tier = -1;

            pthread_mutex_lock(&g_state_lock);
            if (link != NULL && link == g_iphone_iap2_link && g_box_originated_rgi &&
                g_cached_stock_wifi_1d01_len >= 6U && g_iap2_rgi_fallback_tier < 2) {
                g_iap2_rgi_fallback_tier++;
                next_tier = g_iap2_rgi_fallback_tier;
                retry_sess = g_cached_stock_wifi_1d01_session;
                if (next_tier == 1) {
                    uint8_t min_p30[64];
                    uint32_t min_len = build_synthetic_param30_rgi_tlv(min_p30, sizeof(min_p30), 1);
                    retry_len = build_patched_1d01_with_rgi(
                        g_cached_stock_wifi_1d01_pkt,
                        g_cached_stock_wifi_1d01_len,
                        (1U << 0) | (1U << 3),
                        (1U << 1) | (1U << 2),
                        min_p30,
                        min_len,
                        retry_buf,
                        sizeof(retry_buf));
                } else {
                    g_box_originated_rgi = 0;
                    retry_len = g_cached_stock_wifi_1d01_len;
                    memcpy(retry_buf, g_cached_stock_wifi_1d01_pkt, retry_len);
                }
            }
            pthread_mutex_unlock(&g_state_lock);

            if (retry_len >= 6U && g_sym.real_iAP2LinkQueueSendData) {
                (void)g_sym.real_iAP2LinkQueueSendData(link, retry_buf, retry_len, retry_sess, NULL, NULL);
                char rj_log[160];
                snprintf(
                    rj_log,
                    sizeof(rj_log),
                    "[link3] intercepted 0x1D03 IdentificationRejected; resent fallback 0x1D01 (tier=%d, bytes=%u)",
                    next_tier,
                    (unsigned int)retry_len);
                bridge_log(rj_log);
                return 1;
            }
        }
        if (msg_id == 0x1D02U) {
            /* Wi-Fi iPhone IdentificationAccepted (0x1D02): let stock handler transition CPIAP state first,
             * then mark g_iphone_iap2_identified = 1 and replay cached vehicle 0x5200 OR auto-subscribe 0x5200! */
            int32_t rc = g_sym.real_iAP2LinkDataReadyCommon(link, data, dataLen, session);
            void *replay_link = NULL;
            uint8_t replay_sess = 0;
            uint8_t replay_pkt[512];
            uint32_t replay_len = 0;
            int auto_synth_5200 = 0;
            pthread_mutex_lock(&g_state_lock);
            if (link != NULL && link == g_iphone_iap2_link && !g_iphone_iap2_identified) {
                g_iphone_iap2_identified = 1;
                if (g_cached_car_5200_len > 0) {
                    replay_link = g_iphone_iap2_link;
                    replay_sess = g_iphone_ctrl_session;
                    replay_len = g_cached_car_5200_len;
                    memcpy(replay_pkt, g_cached_car_5200_pkt, replay_len);
                } else if (g_box_originated_rgi) {
                    /* Universal 6-byte StartRouteGuidanceUpdates (0x5200, 0 optional TLVs) */
                    static const uint8_t kAutoStart5200[6] = {0x40U, 0x40U, 0x00U, 0x06U, 0x52U, 0x00U};
                    replay_link = g_iphone_iap2_link;
                    replay_sess = g_iphone_ctrl_session;
                    replay_len = sizeof(kAutoStart5200);
                    memcpy(replay_pkt, kAutoStart5200, sizeof(kAutoStart5200));
                    auto_synth_5200 = 1;
                }
            }
            pthread_mutex_unlock(&g_state_lock);
            if (replay_link && replay_len > 0 && g_sym.real_iAP2LinkQueueSendData) {
                (void)g_sym.real_iAP2LinkQueueSendData(replay_link, replay_pkt, replay_len, replay_sess, NULL, NULL);
                bridge_log(auto_synth_5200
                    ? "[link3] auto-sent 0x5200 StartRouteGuidanceUpdates after Wi-Fi iPhone 0x1D02"
                    : "[link3] replayed cached vehicle 0x5200 StartRouteGuidanceUpdates after Wi-Fi iPhone 0x1D02");
            }
            return rc;
        }
        if (is_route_guidance_msg(msg_id)) {
            int is_wifi_iphone = 0;
            int forward_to_car_usb = 0;
            pthread_mutex_lock(&g_state_lock);
            is_wifi_iphone = (link != NULL && link != g_car_iap2_link &&
                              (g_iphone_iap2_link == NULL || link == g_iphone_iap2_link));
            forward_to_car_usb = is_wifi_iphone && g_car_has_route_guidance;
            pthread_mutex_unlock(&g_state_lock);

            if (is_wifi_iphone) {
                /* Parse 0x5201/0x5202/0x5204 for Dynamic Breathing Zoom & S90TBT1 UDP (:55204) */
                if (msg_id == 0x5201U || msg_id == 0x5202U || msg_id == 0x5204U) {
                    handle_iphone_route_guidance_telemetry(msg_id, data, dataLen);
                }
                /* Forward raw iAP2 0x520x to vehicle USB ONLY if vehicle declared RouteGuidance in 0x1D01;
                 * on stock Volvo S90 ADCL_iAP2 (g_car_has_route_guidance == 0), absorb locally (return 1)! */
                if (forward_to_car_usb && g_sym.iap2_send_message_to_proxy_usb && dataLen <= 65535U) {
                    g_sym.iap2_send_message_to_proxy_usb(data, dataLen, 0);
                }
                return 1;
            }
        }
    }
    return g_sym.real_iAP2LinkDataReadyCommon(link, data, dataLen, session);
}

__attribute__((visibility("default")))
uint8_t iAP2LinkQueueSendData(
    void *link,
    const uint8_t *payload,
    uint32_t payloadLen,
    uint8_t session,
    void *ctx,
    void *cb
) {
    resolve_symbols_once();
    if (!g_sym.real_iAP2LinkQueueSendData) {
        return 0;
    }
    if (!g_is_carplay_proxy || !payload || payloadLen < 6U ||
        payload[0] != 0x40U || payload[1] != 0x40U || load_be16(payload + 4) != 0x1D01U) {
        return g_sym.real_iAP2LinkQueueSendData(link, payload, payloadLen, session, ctx, cb);
    }

    /* Leave BluetoothIAP2Session RFCOMM 0x1D01 (Wi-Fi credential handover 0x5703 only) 100% untouched */
    if (!is_carplay_wifi_1d01_payload(payload, payloadLen)) {
        return g_sym.real_iAP2LinkQueueSendData(link, payload, payloadLen, session, ctx, cb);
    }

    int forced = force_altscreen_enabled();
    int rgi_off = iap2_rgi_disabled();
    pthread_mutex_lock(&g_state_lock);
    int is_iphone_carplay_link = (link != NULL && link != g_car_iap2_link);
    if (is_iphone_carplay_link) {
        g_iphone_iap2_link = link;
        g_iphone_ctrl_session = session;
        g_iphone_iap2_identified = 0;
        g_box_originated_rgi = 0;
        if (payloadLen <= sizeof(g_cached_stock_wifi_1d01_pkt)) {
            memcpy(g_cached_stock_wifi_1d01_pkt, payload, payloadLen);
            g_cached_stock_wifi_1d01_len = payloadLen;
            g_cached_stock_wifi_1d01_session = session;
        } else {
            g_cached_stock_wifi_1d01_len = 0;
        }
    }
    int has_car_rg = g_car_has_route_guidance;
    int active_dual = (g_has_dual_displays || forced) && (forced ? 1 : (g_wireless_info_tier == 0));
    int rgi_tier = g_iap2_rgi_fallback_tier;
    int box_rgi = is_iphone_carplay_link && !has_car_rg && active_dual && !rgi_off && (rgi_tier < 2);
    if (box_rgi) {
        g_box_originated_rgi = 1;
    }
    int should_patch = is_iphone_carplay_link && (has_car_rg || box_rgi);
    uint32_t sent_mask = g_car_rg_sent_mask;
    uint32_t recv_mask = g_car_rg_recv_mask;
    uint8_t comp_copy[1024];
    uint32_t comp_len = g_car_param29_len;
    if (comp_len > 0) {
        memcpy(comp_copy, g_car_param29_tlvs, comp_len);
    }
    pthread_mutex_unlock(&g_state_lock);

    if (!should_patch) {
        return g_sym.real_iAP2LinkQueueSendData(link, payload, payloadLen, session, ctx, cb);
    }

    if (!has_car_rg && box_rgi) {
        sent_mask = (1U << 0) | (1U << 3); /* 0x5200 Start | 0x5203 Stop */
        recv_mask = (rgi_tier == 0)
            ? ((1U << 1) | (1U << 2) | (1U << 4)) /* 0x5201 Update | 0x5202 Maneuver | 0x5204 LaneGuidance */
            : ((1U << 1) | (1U << 2));
        comp_len = build_synthetic_param30_rgi_tlv(comp_copy, sizeof(comp_copy), rgi_tier >= 1);
    }

    uint32_t alloc_cap = payloadLen + comp_len + 64U;
    uint8_t *patched = (uint8_t *)malloc(alloc_cap);
    if (!patched) {
        return g_sym.real_iAP2LinkQueueSendData(link, payload, payloadLen, session, ctx, cb);
    }

    uint32_t out_off = build_patched_1d01_with_rgi(
        payload, payloadLen, sent_mask, recv_mask, comp_copy, comp_len, patched, alloc_cap);
    if (out_off < 6U) {
        free(patched);
        return g_sym.real_iAP2LinkQueueSendData(link, payload, payloadLen, session, ctx, cb);
    }

    bridge_log(has_car_rg
        ? "[link3] mirrored vehicle RouteGuidance 0x520x + DisplayComponent into 0x1D01 for iPhone"
        : "[link3] injected box-originated RouteGuidance 0x001E + 0x5200..0x5204 into 0x1D01 for iPhone");
    uint8_t rc = g_sym.real_iAP2LinkQueueSendData(link, patched, out_off, session, ctx, cb);
    free(patched);
    return rc;
}
