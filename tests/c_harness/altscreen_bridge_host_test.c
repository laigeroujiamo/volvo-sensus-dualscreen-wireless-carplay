/*
 * altscreen_bridge_host_test.c — Multi-threaded Native Host Execution Harness for altscreen_bridge.c
 *
 * Links directly against unmodified `altscreen_bridge.c` (compiled freestanding) and exercises:
 *   1. Constructor `unsetenv("LD_PRELOAD")` child-process isolation;
 *   2. Hook 1 (`CFBinaryPlistV0CreateWithData`) + Hook 2 (`AirPlayReceiverServerPlatformCopyProperty`):
 *      non-dict plist CFGetTypeID safety guard, dual-display `displays[0..1]` capture & merge,
 *      4-arg `CFStringGetOrCopyCStringUTF8` (`outStorage` safe), and `extendedFeatures` deduplication;
 *   3. Hook 3 (`AirPlayReceiverSessionSetup`) + Hook 4 (`AirPlayReceiverSessionTearDown`):
 *      12 repeated `streamType=111` SETUP -> multi-frame H.264 relay (`opcode=0` AEAD decrypt with
 *      original 128B header AAD + `opcode=1` raw `avcC` -> vehicle AES-CTR re-encrypt) -> partial
 *      TEARDOWN(111) (`*outDone == 0` keeping main 110 alive!) -> mixed `110+111` SETUP -> corrupt
 *      AEAD tag rejection -> full TEARDOWN(NULL), verifying 0 leaked virtual file descriptors;
 *   4. Hook 5 (`iAP2LinkRunLoopCreateDevice`) + Hook 6 (`_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh`)
 *      + Hook 7 (`iAP2LinkQueueSendData`):
 *      2-fragment `0x40 0x40` `0x1D01` reassembly from vehicle USB, car-vs-iPhone link isolation,
 *      `Param 29` + `0x5200..0x5204` injection, and bidirectional `0x520x` forwarding.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal Win32 threading imports without pulling winsock/io.h name collisions */
typedef void *HANDLE;
typedef unsigned long DWORD;
typedef DWORD (__stdcall *LPTHREAD_START_ROUTINE)(void *);
__declspec(dllimport) HANDLE __stdcall CreateThread(
    void *sec, size_t stack, LPTHREAD_START_ROUTINE fn, void *arg, DWORD flags, DWORD *tid);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE h, DWORD ms);
__declspec(dllimport) int __stdcall CloseHandle(HANDLE h);
__declspec(dllimport) void __stdcall Sleep(DWORD ms);

/* Exports under test from altscreen_bridge.c */
typedef const void *CFTypeRef;
typedef const void *CFStringRef;
typedef const void *CFArrayRef;
typedef void *CFMutableArrayRef;
typedef const void *CFDictionaryRef;
typedef void *CFMutableDictionaryRef;

extern CFTypeRef CFBinaryPlistV0CreateWithData(const void *ptr, size_t len, int32_t *outErr);
extern CFTypeRef AirPlayReceiverServerPlatformCopyProperty(
    void *inServer, uint32_t inFlags, CFStringRef inProp, CFTypeRef inQualifier, int32_t *outErr);
extern int32_t AirPlayReceiverSessionSetup(void *inSession, CFDictionaryRef inReq, CFDictionaryRef *outResp);
extern int32_t AirPlayReceiverSessionTearDown(
    void *inSession, CFDictionaryRef inReq, int32_t inReason, uint8_t *outDone);
extern int32_t AirPlayReceiverSessionForceKeyFrame(
    void *inSession, void *inCompletion, void *inContext);
extern void *iAP2LinkRunLoopCreateDevice(
    void *synParam, void *context, void *sendPacketCb, void *signalSendBuffCb,
    void *recvDataCb, void *connectedCb, void *sendDetectCb,
    int8_t bValidateSYN, uint8_t maxPacketSentAtOnce, uint8_t *linkRLBuffer);
extern int32_t _Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(
    void *link, uint8_t *data, uint32_t dataLen, uint8_t session);
extern uint8_t iAP2LinkQueueSendData(
    void *link, const uint8_t *payload, uint32_t payloadLen, uint8_t session, void *ctx, void *cb);

/* Spinlock helper for deterministic in-memory virtual FD & CFLite mocks */
static volatile long g_vfd_spin = 0;
static void spin_lock(volatile long *lk) {
    while (__atomic_exchange_n(lk, 1L, __ATOMIC_ACQUIRE) != 0L) {
        Sleep(0);
    }
}
static void spin_unlock(volatile long *lk) {
    __atomic_store_n(lk, 0L, __ATOMIC_RELEASE);
}

/* =========================================================================
 * Virtual Linux File Descriptor / Pipe / TCP Loopback Subsystem
 * ========================================================================= */
#define MAX_VFDS 128
#define RING_CAP 65536

enum {
    VFD_NONE = 0,
    VFD_PIPE_RD,
    VFD_PIPE_WR,
    VFD_LISTEN,
    VFD_STREAM,
    VFD_DGRAM
};

typedef struct {
    uint8_t data[RING_CAP];
    size_t head;
    size_t tail;
    size_t count;
    int closed_wr;
} vring_t;

typedef struct {
    int kind;
    uint16_t port;
    int peer_fd;
    int pending_accept_fd;
    int shutdown_flag;
    vring_t *rx_ring;
    vring_t *tx_ring;
} vfd_t;

static vfd_t g_vfds[MAX_VFDS];
static uint16_t g_next_ephemeral_port = 41000;
static int g_mock_errno = 0;
static int g_unsetenv_ld_preload_calls = 0;
static int g_force_altscreen_flag = 0;
static uint16_t g_last_udp_port = 0;
static uint8_t g_last_udp_pkt[256];
static size_t g_last_udp_len = 0;
static int g_udp_packets_sent = 0;

int *__errno_location(void) {
    return &g_mock_errno;
}

int unsetenv(const char *name) {
    if (name && strcmp(name, "LD_PRELOAD") == 0) {
        g_unsetenv_ld_preload_calls++;
    }
    return 0;
}

int access(const char *pathname, int mode) {
    (void)mode;
    if (pathname && strstr(pathname, "force_altscreen_info") != NULL) {
        return g_force_altscreen_flag ? 0 : -1;
    }
    return -1;
}

uint16_t htons(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

uint16_t ntohs(uint16_t v) {
    return htons(v);
}

unsigned int if_nametoindex(const char *ifname) {
    (void)ifname;
    return 2U;
}

typedef struct {
    void *(*fn)(void *);
    void *arg;
} thread_shim_t;

static DWORD __stdcall win_thread_entry(void *p) {
    thread_shim_t *sh = (thread_shim_t *)p;
    void *(*fn)(void *) = sh->fn;
    void *arg = sh->arg;
    free(sh);
    fn(arg);
    return 0;
}

int pthread_create(uintptr_t *thread, const void *attr, void *(*start_routine)(void *), void *arg) {
    (void)attr;
    thread_shim_t *sh = (thread_shim_t *)malloc(sizeof(thread_shim_t));
    if (!sh) return -1;
    sh->fn = start_routine;
    sh->arg = arg;
    HANDLE h = CreateThread(NULL, 0, &win_thread_entry, sh, 0, NULL);
    if (!h) {
        free(sh);
        return -1;
    }
    *thread = (uintptr_t)h;
    return 0;
}

int pthread_join(uintptr_t thread, void **retval) {
    (void)retval;
    HANDLE h = (HANDLE)(uintptr_t)thread;
    WaitForSingleObject(h, 5000);
    CloseHandle(h);
    return 0;
}

int pthread_mutex_lock(void *m) {
    volatile long *slot = (volatile long *)m;
    spin_lock(slot);
    return 0;
}

int pthread_mutex_unlock(void *m) {
    volatile long *slot = (volatile long *)m;
    spin_unlock(slot);
    return 0;
}

static int alloc_vfd_locked(int kind) {
    for (int i = 3; i < MAX_VFDS; i++) {
        if (g_vfds[i].kind == VFD_NONE) {
            memset(&g_vfds[i], 0, sizeof(vfd_t));
            g_vfds[i].kind = kind;
            g_vfds[i].peer_fd = -1;
            g_vfds[i].pending_accept_fd = -1;
            return i;
        }
    }
    return -1;
}

static int count_open_vfds(void) {
    int c = 0;
    spin_lock(&g_vfd_spin);
    for (int i = 3; i < MAX_VFDS; i++) {
        if (g_vfds[i].kind != VFD_NONE) c++;
    }
    spin_unlock(&g_vfd_spin);
    return c;
}

int pipe(int pipefd[2]) {
    spin_lock(&g_vfd_spin);
    int rfd = alloc_vfd_locked(VFD_PIPE_RD);
    int wfd = alloc_vfd_locked(VFD_PIPE_WR);
    if (rfd < 0 || wfd < 0) {
        if (rfd >= 0) g_vfds[rfd].kind = VFD_NONE;
        if (wfd >= 0) g_vfds[wfd].kind = VFD_NONE;
        spin_unlock(&g_vfd_spin);
        return -1;
    }
    vring_t *ring = (vring_t *)calloc(1, sizeof(vring_t));
    g_vfds[rfd].rx_ring = ring;
    g_vfds[rfd].peer_fd = wfd;
    g_vfds[wfd].tx_ring = ring;
    g_vfds[wfd].peer_fd = rfd;
    pipefd[0] = rfd;
    pipefd[1] = wfd;
    spin_unlock(&g_vfd_spin);
    return 0;
}

int socket(int domain, int type, int protocol) {
    (void)domain;
    (void)protocol;
    spin_lock(&g_vfd_spin);
    int fd = alloc_vfd_locked((type == 2) ? VFD_DGRAM : VFD_STREAM);
    spin_unlock(&g_vfd_spin);
    return fd;
}

int setsockopt(int sockfd, int level, int optname, const void *optval, uint32_t optlen) {
    (void)sockfd;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return 0;
}

int bind(int sockfd, const void *addr, uint32_t addrlen) {
    (void)addrlen;
    const uint16_t *u16 = (const uint16_t *)addr;
    uint16_t p = ntohs(u16[1]);
    spin_lock(&g_vfd_spin);
    if (p == 0) p = ++g_next_ephemeral_port;
    g_vfds[sockfd].port = p;
    spin_unlock(&g_vfd_spin);
    return 0;
}

int listen(int sockfd, int backlog) {
    (void)backlog;
    spin_lock(&g_vfd_spin);
    g_vfds[sockfd].kind = VFD_LISTEN;
    spin_unlock(&g_vfd_spin);
    return 0;
}

int getsockname(int sockfd, void *addr, uint32_t *addrlen) {
    (void)addrlen;
    uint16_t *u16 = (uint16_t *)addr;
    spin_lock(&g_vfd_spin);
    u16[1] = htons(g_vfds[sockfd].port);
    spin_unlock(&g_vfd_spin);
    return 0;
}

int connect(int sockfd, const void *addr, uint32_t addrlen) {
    (void)addrlen;
    const uint16_t *u16 = (const uint16_t *)addr;
    uint16_t target_port = ntohs(u16[1]);
    spin_lock(&g_vfd_spin);
    if (sockfd >= 3 && sockfd < MAX_VFDS && g_vfds[sockfd].kind == VFD_DGRAM) {
        g_vfds[sockfd].port = target_port;
        spin_unlock(&g_vfd_spin);
        return 0;
    }
    int lfd = -1;
    for (int i = 3; i < MAX_VFDS; i++) {
        if (g_vfds[i].kind == VFD_LISTEN && g_vfds[i].port == target_port && g_vfds[i].pending_accept_fd < 0) {
            lfd = i;
            break;
        }
    }
    if (lfd < 0) {
        spin_unlock(&g_vfd_spin);
        return -1;
    }
    int sfd = alloc_vfd_locked(VFD_STREAM);
    if (sfd < 0) {
        spin_unlock(&g_vfd_spin);
        return -1;
    }
    vring_t *c2s = (vring_t *)calloc(1, sizeof(vring_t));
    vring_t *s2c = (vring_t *)calloc(1, sizeof(vring_t));
    g_vfds[sockfd].tx_ring = c2s;
    g_vfds[sockfd].rx_ring = s2c;
    g_vfds[sockfd].peer_fd = sfd;
    g_vfds[sfd].rx_ring = c2s;
    g_vfds[sfd].tx_ring = s2c;
    g_vfds[sfd].peer_fd = sockfd;
    g_vfds[lfd].pending_accept_fd = sfd;
    spin_unlock(&g_vfd_spin);
    return 0;
}

int accept(int sockfd, void *addr, uint32_t *addrlen) {
    (void)addr;
    (void)addrlen;
    spin_lock(&g_vfd_spin);
    int afd = g_vfds[sockfd].pending_accept_fd;
    g_vfds[sockfd].pending_accept_fd = -1;
    spin_unlock(&g_vfd_spin);
    return afd;
}

struct mock_pollfd {
    int fd;
    short events;
    short revents;
};

int poll(struct mock_pollfd *fds, unsigned long nfds, int timeout_ms) {
    int elapsed = 0;
    for (;;) {
        int ready = 0;
        spin_lock(&g_vfd_spin);
        for (unsigned long i = 0; i < nfds; i++) {
            fds[i].revents = 0;
            int fd = fds[i].fd;
            if (fd < 3 || fd >= MAX_VFDS || g_vfds[fd].kind == VFD_NONE) {
                fds[i].revents = 0x0008; /* POLLERR */
                ready++;
                continue;
            }
            vfd_t *v = &g_vfds[fd];
            if (v->shutdown_flag) {
                fds[i].revents = 0x0010; /* POLLHUP */
                ready++;
            } else if (v->kind == VFD_LISTEN && v->pending_accept_fd >= 0) {
                fds[i].revents = 0x0001; /* POLLIN */
                ready++;
            } else if (v->rx_ring && (v->rx_ring->count > 0 || v->rx_ring->closed_wr)) {
                fds[i].revents = (short)(0x0001 | (v->rx_ring->closed_wr ? 0x0010 : 0));
                ready++;
            }
        }
        spin_unlock(&g_vfd_spin);
        if (ready > 0 || (timeout_ms >= 0 && elapsed >= timeout_ms)) {
            return ready;
        }
        Sleep(2);
        elapsed += 2;
    }
}

ptrdiff_t read(int fd, void *buf, size_t count) {
    spin_lock(&g_vfd_spin);
    if (fd < 3 || fd >= MAX_VFDS || g_vfds[fd].kind == VFD_NONE || !g_vfds[fd].rx_ring) {
        spin_unlock(&g_vfd_spin);
        return -1;
    }
    vring_t *r = g_vfds[fd].rx_ring;
    if (r->count == 0) {
        spin_unlock(&g_vfd_spin);
        return 0;
    }
    size_t n = (count < r->count) ? count : r->count;
    uint8_t *out = (uint8_t *)buf;
    for (size_t i = 0; i < n; i++) {
        out[i] = r->data[r->head];
        r->head = (r->head + 1U) % RING_CAP;
    }
    r->count -= n;
    spin_unlock(&g_vfd_spin);
    return (ptrdiff_t)n;
}

static ptrdiff_t ring_write_common(int fd, const void *buf, size_t count) {
    spin_lock(&g_vfd_spin);
    if (fd < 3 || fd >= MAX_VFDS || g_vfds[fd].kind == VFD_NONE || g_vfds[fd].shutdown_flag || !g_vfds[fd].tx_ring) {
        spin_unlock(&g_vfd_spin);
        return -1;
    }
    vring_t *r = g_vfds[fd].tx_ring;
    if (r->closed_wr || (RING_CAP - r->count) == 0) {
        spin_unlock(&g_vfd_spin);
        return -1;
    }
    size_t n = (count < (RING_CAP - r->count)) ? count : (RING_CAP - r->count);
    const uint8_t *in = (const uint8_t *)buf;
    for (size_t i = 0; i < n; i++) {
        r->data[r->tail] = in[i];
        r->tail = (r->tail + 1U) % RING_CAP;
    }
    r->count += n;
    spin_unlock(&g_vfd_spin);
    return (ptrdiff_t)n;
}

ptrdiff_t write(int fd, const void *buf, size_t count) {
    return ring_write_common(fd, buf, count);
}

ptrdiff_t send(int sockfd, const void *buf, size_t len, int flags) {
    /* Verify MSG_NOSIGNAL (0x4000) is always passed by altscreen_bridge.c */
    if ((flags & 0x4000) == 0) {
        return -1;
    }
    spin_lock(&g_vfd_spin);
    if (sockfd >= 3 && sockfd < MAX_VFDS && g_vfds[sockfd].kind == VFD_DGRAM) {
        g_last_udp_port = g_vfds[sockfd].port;
        g_last_udp_len = (len <= sizeof(g_last_udp_pkt)) ? len : sizeof(g_last_udp_pkt);
        if (buf && g_last_udp_len > 0) {
            memcpy(g_last_udp_pkt, buf, g_last_udp_len);
        }
        g_udp_packets_sent++;
        spin_unlock(&g_vfd_spin);
        return (ptrdiff_t)len;
    }
    spin_unlock(&g_vfd_spin);
    return ring_write_common(sockfd, buf, len);
}

int shutdown(int sockfd, int how) {
    (void)how;
    spin_lock(&g_vfd_spin);
    if (sockfd >= 3 && sockfd < MAX_VFDS && g_vfds[sockfd].kind != VFD_NONE) {
        g_vfds[sockfd].shutdown_flag = 1;
        if (g_vfds[sockfd].tx_ring) g_vfds[sockfd].tx_ring->closed_wr = 1;
        if (g_vfds[sockfd].rx_ring) g_vfds[sockfd].rx_ring->closed_wr = 1;
    }
    spin_unlock(&g_vfd_spin);
    return 0;
}

int close(int fd) {
    spin_lock(&g_vfd_spin);
    if (fd >= 3 && fd < MAX_VFDS && g_vfds[fd].kind != VFD_NONE) {
        vfd_t *v = &g_vfds[fd];
        int peer = v->peer_fd;
        if (v->tx_ring) v->tx_ring->closed_wr = 1;
        if (peer >= 3 && peer < MAX_VFDS && g_vfds[peer].kind != VFD_NONE) {
            g_vfds[peer].peer_fd = -1;
        } else {
            if (v->rx_ring && v->rx_ring != v->tx_ring) free(v->rx_ring);
            if (v->tx_ring) free(v->tx_ring);
        }
        memset(v, 0, sizeof(*v));
    }
    spin_unlock(&g_vfd_spin);
    return 0;
}

/* =========================================================================
 * Minimal CFLite / AirPlay / Crypto / iAP2 Mock Runtime for dlsym()
 * ========================================================================= */
enum {
    MOCK_CF_STR = 101,
    MOCK_CF_INT = 102,
    MOCK_CF_BOOL = 103,
    MOCK_CF_ARR = 104,
    MOCK_CF_DICT = 105,
    MOCK_CF_HTTP_MSG = 106,
    MOCK_CF_DATA = 107
};

typedef struct mock_cf {
    uint32_t type_id;
    int refcount;
    char str_val[160];
    int64_t int_val;
    uint8_t data_val[64];
    size_t data_len;
    struct mock_cf *items[32];
    struct mock_cf *keys[32];
    int count;
} mock_cf_t;

static mock_cf_t g_cf_true = {MOCK_CF_BOOL, 0x7FFFFFFF, "", 1, {0}, 0, {0}, {0}, 0};
static const void *g_kCFLBooleanTrue = &g_cf_true;
static int g_dummy_cb_arr = 1, g_dummy_cb_dk = 2, g_dummy_cb_dv = 3;

static mock_cf_t *cf_new(uint32_t tid) {
    mock_cf_t *o = (mock_cf_t *)calloc(1, sizeof(mock_cf_t));
    o->type_id = tid;
    o->refcount = 1;
    return o;
}

static CFTypeRef mock_CFRetain(CFTypeRef p) {
    if (!p) return NULL;
    mock_cf_t *o = (mock_cf_t *)p;
    if (o->refcount < 0x70000000) o->refcount++;
    return p;
}

static void mock_CFRelease(CFTypeRef p) {
    if (!p) return;
    mock_cf_t *o = (mock_cf_t *)p;
    if (o->type_id == MOCK_CF_HTTP_MSG) {
        free((void *)p);
        return;
    }
    if (o->refcount >= 0x70000000) return;
    if (--o->refcount <= 0) {
        for (int i = 0; i < o->count; i++) {
            if (o->keys[i]) mock_CFRelease(o->keys[i]);
            if (o->items[i]) mock_CFRelease(o->items[i]);
        }
        free(o);
    }
}

static uint32_t mock_CFGetTypeID(CFTypeRef p) { return p ? ((const mock_cf_t *)p)->type_id : 0; }
static uint32_t mock_CFDictionaryGetTypeID(void) { return MOCK_CF_DICT; }
static uint32_t mock_CFArrayGetTypeID(void) { return MOCK_CF_ARR; }
static uint32_t mock_CFStringGetTypeID(void) { return MOCK_CF_STR; }

static CFStringRef mock_CFStringCreateWithCString(const void *a, const char *s, uint32_t enc) {
    (void)a;
    (void)enc;
    mock_cf_t *o = cf_new(MOCK_CF_STR);
    snprintf(o->str_val, sizeof(o->str_val), "%s", s ? s : "");
    return o;
}

static int32_t mock_CFStringGetOrCopyCStringUTF8(
    CFStringRef inStr, const char **outUTF8, char **outStorage, size_t *outLen
) {
    const mock_cf_t *o = (const mock_cf_t *)inStr;
    if (!o || o->type_id != MOCK_CF_STR || !outUTF8 || !outStorage) return -6705;
    *outUTF8 = o->str_val;
    *outStorage = NULL;
    if (outLen) *outLen = strlen(o->str_val);
    return 0;
}

static CFMutableArrayRef mock_CFArrayCreateMutable(const void *a, int32_t c, const void *cb) {
    (void)a; (void)c; (void)cb;
    return cf_new(MOCK_CF_ARR);
}

static void mock_CFArrayAppendValue(CFMutableArrayRef arr, CFTypeRef val) {
    mock_cf_t *a = (mock_cf_t *)arr;
    if (a && val && a->count < 32) {
        a->items[a->count++] = (mock_cf_t *)mock_CFRetain(val);
    }
}

static CFMutableArrayRef mock_CFArrayCreateMutableCopy(const void *al, int32_t c, CFArrayRef src) {
    mock_cf_t *cp = (mock_cf_t *)mock_CFArrayCreateMutable(al, c, NULL);
    const mock_cf_t *s = (const mock_cf_t *)src;
    if (s) {
        for (int i = 0; i < s->count; i++) mock_CFArrayAppendValue(cp, s->items[i]);
    }
    return cp;
}

static int32_t mock_CFArrayGetCount(CFArrayRef arr) {
    return arr ? ((const mock_cf_t *)arr)->count : 0;
}

static CFTypeRef mock_CFArrayGetValueAtIndex(CFArrayRef arr, int32_t idx) {
    const mock_cf_t *a = (const mock_cf_t *)arr;
    if (!a || idx < 0 || idx >= a->count) return NULL;
    return a->items[idx];
}

static int32_t mock_CFArrayAppendCString(CFMutableArrayRef arr, const char *s, size_t len) {
    (void)len;
    CFStringRef cs = mock_CFStringCreateWithCString(NULL, s, 0x08000100U);
    mock_CFArrayAppendValue(arr, cs);
    mock_CFRelease(cs);
    return 0;
}

static void mock_CFArrayRemoveValueAtIndex(CFMutableArrayRef arr, int32_t idx) {
    mock_cf_t *a = (mock_cf_t *)arr;
    if (!a || idx < 0 || idx >= a->count) return;
    mock_CFRelease(a->items[idx]);
    for (int i = idx; i + 1 < a->count; i++) a->items[i] = a->items[i + 1];
    a->count--;
}

static CFMutableDictionaryRef mock_CFDictionaryCreateMutable(const void *a, int32_t c, const void *k, const void *v) {
    (void)a; (void)c; (void)k; (void)v;
    return cf_new(MOCK_CF_DICT);
}

static void mock_CFDictionarySetValue(CFMutableDictionaryRef dict, CFTypeRef key, CFTypeRef val) {
    mock_cf_t *d = (mock_cf_t *)dict;
    const mock_cf_t *k = (const mock_cf_t *)key;
    if (!d || !k || !val) return;
    for (int i = 0; i < d->count; i++) {
        if (strcmp(d->keys[i]->str_val, k->str_val) == 0) {
            mock_CFRelease(d->items[i]);
            d->items[i] = (mock_cf_t *)mock_CFRetain(val);
            return;
        }
    }
    if (d->count < 32) {
        d->keys[d->count] = (mock_cf_t *)mock_CFRetain(key);
        d->items[d->count] = (mock_cf_t *)mock_CFRetain(val);
        d->count++;
    }
}

static CFMutableDictionaryRef mock_CFDictionaryCreateMutableCopy(const void *a, int32_t c, CFDictionaryRef src) {
    mock_cf_t *cp = (mock_cf_t *)mock_CFDictionaryCreateMutable(a, c, NULL, NULL);
    const mock_cf_t *s = (const mock_cf_t *)src;
    if (s) {
        for (int i = 0; i < s->count; i++) mock_CFDictionarySetValue(cp, s->keys[i], s->items[i]);
    }
    return cp;
}

static CFTypeRef mock_CFDictionaryGetValue(CFDictionaryRef dict, CFTypeRef key) {
    const mock_cf_t *d = (const mock_cf_t *)dict;
    const mock_cf_t *k = (const mock_cf_t *)key;
    if (!d || d->type_id != MOCK_CF_DICT || !k) return NULL;
    for (int i = 0; i < d->count; i++) {
        if (strcmp(d->keys[i]->str_val, k->str_val) == 0) return d->items[i];
    }
    return NULL;
}

static int32_t mock_CFDictionarySetInt64(CFMutableDictionaryRef dict, CFTypeRef key, int64_t val) {
    mock_cf_t *n = cf_new(MOCK_CF_INT);
    n->int_val = val;
    mock_CFDictionarySetValue(dict, key, n);
    mock_CFRelease(n);
    return 0;
}

static int64_t mock_CFDictionaryGetInt64(CFDictionaryRef dict, CFTypeRef key, int32_t *outErr) {
    const mock_cf_t *v = (const mock_cf_t *)mock_CFDictionaryGetValue(dict, key);
    if (!v || v->type_id != MOCK_CF_INT) {
        if (outErr) *outErr = -6705;
        return 0;
    }
    if (outErr) *outErr = 0;
    return v->int_val;
}

static int32_t mock_CFDictionarySetCString(CFMutableDictionaryRef dict, CFTypeRef key, const char *s, size_t len) {
    (void)len;
    CFStringRef cs = mock_CFStringCreateWithCString(NULL, s, 0x08000100U);
    mock_CFDictionarySetValue(dict, key, cs);
    mock_CFRelease(cs);
    return 0;
}

static int32_t mock_CFDictionarySetData(CFMutableDictionaryRef dict, CFTypeRef key, const void *data, size_t len) {
    mock_cf_t *d = cf_new(MOCK_CF_DATA);
    size_t copy_n = (len <= sizeof(d->data_val)) ? len : sizeof(d->data_val);
    if (data && copy_n > 0) memcpy(d->data_val, data, copy_n);
    d->data_len = copy_n;
    mock_CFDictionarySetValue(dict, key, d);
    mock_CFRelease(d);
    return 0;
}

static char *mock_CFDictionaryGetCString(CFDictionaryRef dict, CFTypeRef key, char *buf, size_t maxLen, int32_t *outErr) {
    const mock_cf_t *v = (const mock_cf_t *)mock_CFDictionaryGetValue(dict, key);
    if (!v || v->type_id != MOCK_CF_STR) {
        if (buf && maxLen > 0) buf[0] = '\0';
        if (outErr) *outErr = -6705;
        return buf;
    }
    snprintf(buf, maxLen, "%s", v->str_val);
    if (outErr) *outErr = 0;
    return buf;
}

static CFTypeRef mock_CFPropertyListCreateDeepCopy(const void *alloc, CFTypeRef plist, uint32_t mut) {
    const mock_cf_t *o = (const mock_cf_t *)plist;
    if (!o) return NULL;
    if (o->type_id == MOCK_CF_DICT) {
        mock_cf_t *d = cf_new(MOCK_CF_DICT);
        for (int i = 0; i < o->count; i++) {
            CFTypeRef ch = mock_CFPropertyListCreateDeepCopy(alloc, o->items[i], mut);
            mock_CFDictionarySetValue(d, o->keys[i], ch);
            mock_CFRelease(ch);
        }
        return d;
    }
    if (o->type_id == MOCK_CF_ARR) {
        mock_cf_t *a = cf_new(MOCK_CF_ARR);
        for (int i = 0; i < o->count; i++) {
            CFTypeRef ch = mock_CFPropertyListCreateDeepCopy(alloc, o->items[i], mut);
            mock_CFArrayAppendValue(a, ch);
            mock_CFRelease(ch);
        }
        return a;
    }
    return mock_CFRetain(plist);
}

/* Mock bplist registry: pointer to CFTypeRef pointer passed as 8-byte payload */
static CFTypeRef mock_real_CFBinaryPlistV0CreateWithData(const void *ptr, size_t len, int32_t *outErr) {
    if (!ptr || len < sizeof(void *)) {
        if (outErr) *outErr = -6705;
        return NULL;
    }
    CFTypeRef obj = *(const CFTypeRef *)ptr;
    if (outErr) *outErr = 0;
    return mock_CFPropertyListCreateDeepCopy(NULL, obj, 0);
}

/* Mock AirPlay stock platform property:
 *   mode 0 = single-screen fallback (e.g. V4.13_beta [r10+#0xb8]==NULL): returns 1 display + NULL extendedFeatures
 *   mode 1 = real V4.0.4_0913 [gProxyInfos+0xc8/+0xbc]: already returns 2 displays (with viewAreas) + extendedFeatures
 *   mode 2 = stripped 2-display array (displays[1] has matching uuid but missing viewAreas/initialURL) */
static int g_mock_platform_prop_mode = 0;

static CFTypeRef mock_real_AirPlayReceiverServerPlatformCopyProperty(
    void *inServer, uint32_t inFlags, CFStringRef inProp, CFTypeRef inQualifier, int32_t *outErr
) {
    (void)inServer; (void)inFlags; (void)inQualifier;
    const mock_cf_t *p = (const mock_cf_t *)inProp;
    if (p && strcmp(p->str_val, "displays") == 0) {
        CFMutableArrayRef arr = mock_CFArrayCreateMutable(NULL, 0, NULL);
        CFMutableDictionaryRef d0 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFStringRef k_w = mock_CFStringCreateWithCString(NULL, "widthPixels", 0);
        CFStringRef k_u = mock_CFStringCreateWithCString(NULL, "uuid", 0);
        mock_CFDictionarySetCString(d0, k_u, "e5f7a68d-7b0f-4305-984b-974f677a150b", (size_t)-1);
        mock_CFDictionarySetInt64(d0, k_w, 748);
        mock_CFArrayAppendValue(arr, d0);
        mock_CFRelease(d0);
        if (g_mock_platform_prop_mode >= 1) {
            CFMutableDictionaryRef d1 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
            mock_CFDictionarySetCString(d1, k_u, "volvo-dim-du1-alt-uuid", (size_t)-1);
            mock_CFDictionarySetInt64(d1, k_w, 640);
            if (g_mock_platform_prop_mode == 1) {
                CFStringRef k_url = mock_CFStringCreateWithCString(NULL, "initialURL", 0);
                mock_CFDictionarySetCString(
                    d1, k_url, "maps:/car/instrumentcluster?showETA=yes&maneuverLayout=topAligned", (size_t)-1);
                mock_CFRelease(k_url);
            }
            mock_CFArrayAppendValue(arr, d1);
            mock_CFRelease(d1);
        }
        mock_CFRelease(k_u);
        mock_CFRelease(k_w);
        if (outErr) *outErr = 0;
        return arr;
    }
    if (p && strcmp(p->str_val, "extendedFeatures") == 0 && g_mock_platform_prop_mode == 1) {
        CFMutableArrayRef ext = mock_CFArrayCreateMutable(NULL, 0, NULL);
        mock_CFArrayAppendCString(ext, "altScreen", (size_t)-1);
        mock_CFArrayAppendCString(ext, "enhancedSiri", (size_t)-1);
        mock_CFArrayAppendCString(ext, "viewAreas", (size_t)-1);
        if (outErr) *outErr = 0;
        return ext;
    }
    if (p && strcmp(p->str_val, "hidDevices") == 0) {
        /* Stock Volvo S90 hidDevices: 2 main-screen HID devices bound to displays[0] */
        CFMutableArrayRef hids = mock_CFArrayCreateMutable(NULL, 0, NULL);
        CFStringRef k_u = mock_CFStringCreateWithCString(NULL, "uuid", 0);
        CFStringRef k_du = mock_CFStringCreateWithCString(NULL, "displayUUID", 0);
        for (int hi = 0; hi < 2; hi++) {
            CFMutableDictionaryRef hd = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
            mock_CFDictionarySetCString(
                hd, k_u, hi == 0 ? "7ee6156d-3537-44ad-a91d-06152fa9e695" : "b35302e5-66f7-4721-b0d2-84571a719aef",
                (size_t)-1);
            mock_CFDictionarySetCString(hd, k_du, "bc:75:36:00:00:01", (size_t)-1);
            mock_CFArrayAppendValue(hids, hd);
            mock_CFRelease(hd);
        }
        mock_CFRelease(k_u);
        mock_CFRelease(k_du);
        if (outErr) *outErr = 0;
        return hids;
    }
    if (outErr) *outErr = -6727;
    return NULL;
}

static int g_stock_setup_calls = 0;
static int g_stock_phase1_setup_calls = 0;
static int g_stock_teardown_calls = 0;
static int g_stock_force_kf_calls = 0;
static int g_alt_send_cmd_calls = 0;
static int g_hid_send_report_calls = 0;
static int g_hid_zoom_in_presses = 0;
static int g_hid_zoom_out_presses = 0;
static int g_hid_zoom_releases = 0;
static char g_last_hid_uuid[96];
static char g_last_cmd_type[64];
static char g_last_cmd_uuid[96];
static char g_last_cmd_params_display_uuid[96];

/* Forward declarations of PLT hooks defined in altscreen_bridge.c so mock_real_AirPlayCopyServerInfo can call Hook 2 */
extern CFTypeRef AirPlayReceiverServerPlatformCopyProperty(
    void *inServer, uint32_t inFlags, CFStringRef inProp, CFTypeRef inQualifier, int32_t *outErr);
extern CFDictionaryRef AirPlayCopyServerInfo(void *inSession, CFArrayRef inProperties, int32_t *outErr);

/* Reproduces stock V4.0.4 libAirPlay.so@0x00b738 (`sourceVersion="320.17.3"`):
 * Queries `"displays"`, `"extendedFeatures"`, and `"hidDevices"` via `AirPlayReceiverServerPlatformCopyProperty`,
 * and NEVER emits `"enabledFeatures"` on its own (0 `"enabledFeatures"` strings in stock libAirPlay.so). */
static CFDictionaryRef mock_real_AirPlayCopyServerInfo(void *inSession, CFArrayRef inProperties, int32_t *outErr) {
    (void)inSession; (void)inProperties;
    CFMutableDictionaryRef info = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
    CFStringRef k_sv = mock_CFStringCreateWithCString(NULL, "sourceVersion", 0);
    CFStringRef k_disps = mock_CFStringCreateWithCString(NULL, "displays", 0);
    CFStringRef k_ext = mock_CFStringCreateWithCString(NULL, "extendedFeatures", 0);
    CFStringRef k_hids = mock_CFStringCreateWithCString(NULL, "hidDevices", 0);
    mock_CFDictionarySetCString(info, k_sv, "320.17.3", (size_t)-1);

    int32_t perr = 0;
    CFTypeRef disps = AirPlayReceiverServerPlatformCopyProperty(NULL, 1, k_disps, NULL, &perr);
    if (disps && perr == 0) {
        mock_CFDictionarySetValue(info, k_disps, disps);
    }
    if (disps) mock_CFRelease(disps);

    perr = 0;
    CFTypeRef ext = AirPlayReceiverServerPlatformCopyProperty(NULL, 1, k_ext, NULL, &perr);
    if (ext && perr == 0) {
        mock_CFDictionarySetValue(info, k_ext, ext);
    }
    if (ext) mock_CFRelease(ext);

    perr = 0;
    CFTypeRef hids = AirPlayReceiverServerPlatformCopyProperty(NULL, 1, k_hids, NULL, &perr);
    if (hids && perr == 0) {
        mock_CFDictionarySetValue(info, k_hids, hids);
    }
    if (hids) mock_CFRelease(hids);

    mock_CFRelease(k_sv);
    mock_CFRelease(k_disps);
    mock_CFRelease(k_ext);
    mock_CFRelease(k_hids);
    if (outErr) *outErr = 0;
    return info;
}

static int32_t mock_real_AirPlayReceiverSessionSetup(void *inSession, CFDictionaryRef inReq, CFDictionaryRef *outResp) {
    (void)inSession;
    CFStringRef ks = mock_CFStringCreateWithCString(NULL, "streams", 0);
    CFArrayRef arr = (CFArrayRef)mock_CFDictionaryGetValue(inReq, ks);
    if (!arr) {
        /* Phase-1 session SETUP (timingPort / eventPort; streams == NULL) */
        g_stock_phase1_setup_calls++;
        CFMutableDictionaryRef p1_resp = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFStringRef kep = mock_CFStringCreateWithCString(NULL, "eventPort", 0);
        CFStringRef ktp = mock_CFStringCreateWithCString(NULL, "timingPort", 0);
        mock_CFDictionarySetInt64(p1_resp, kep, 51000);
        mock_CFDictionarySetInt64(p1_resp, ktp, 51001);
        mock_CFRelease(kep); mock_CFRelease(ktp); mock_CFRelease(ks);
        if (outResp) *outResp = p1_resp;
        else mock_CFRelease(p1_resp);
        return 0;
    }
    g_stock_setup_calls++;
    /* Stock libAirPlay hard-rejects streamType == 111 with -6727! */
    CFStringRef kt = mock_CFStringCreateWithCString(NULL, "type", 0);
    CFStringRef kp = mock_CFStringCreateWithCString(NULL, "dataPort", 0);
    int32_t n = mock_CFArrayGetCount(arr);
    for (int32_t i = 0; i < n; i++) {
        CFDictionaryRef item = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(arr, i);
        int32_t err = 0;
        if (mock_CFDictionaryGetInt64(item, kt, &err) == 111) {
            mock_CFRelease(ks); mock_CFRelease(kt); mock_CFRelease(kp);
            return -6727;
        }
    }
    CFMutableDictionaryRef resp = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
    CFMutableArrayRef r_arr = mock_CFArrayCreateMutable(NULL, 0, NULL);
    CFMutableDictionaryRef r0 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
    mock_CFDictionarySetInt64(r0, kt, 110);
    mock_CFDictionarySetInt64(r0, kp, 7110);
    mock_CFArrayAppendValue(r_arr, r0);
    mock_CFDictionarySetValue(resp, ks, r_arr);
    mock_CFRelease(r0); mock_CFRelease(r_arr);
    mock_CFRelease(ks); mock_CFRelease(kt); mock_CFRelease(kp);
    if (outResp) *outResp = resp;
    else mock_CFRelease(resp);
    return 0;
}

static int32_t mock_real_AirPlayReceiverSessionTearDown(
    void *inSession, CFDictionaryRef inReq, int32_t inReason, uint8_t *outDone
) {
    (void)inSession; (void)inReq; (void)inReason;
    g_stock_teardown_calls++;
    if (outDone) *outDone = 1;
    return 0;
}

static int32_t mock_real_AirPlayReceiverSessionForceKeyFrame(
    void *inSession, void *inCompletion, void *inContext
) {
    (void)inSession; (void)inCompletion; (void)inContext;
    g_stock_force_kf_calls++;
    return 0;
}

static int32_t mock_AirPlayReceiverSessionSendCommand(
    void *inSession, CFDictionaryRef inCmd, void *inCompletion, void *inContext
) {
    (void)inSession; (void)inCompletion; (void)inContext;
    if (inCmd) {
        int32_t err = 0;
        char cmd_t[64];
        cmd_t[0] = '\0';
        CFStringRef kt = mock_CFStringCreateWithCString(NULL, "type", 0);
        CFStringRef ku = mock_CFStringCreateWithCString(NULL, "uuid", 0);
        mock_CFDictionaryGetCString(inCmd, kt, cmd_t, sizeof(cmd_t), &err);
        if (strcmp(cmd_t, "hidSendReport") == 0) {
            g_hid_send_report_calls++;
            mock_CFDictionaryGetCString(inCmd, ku, g_last_hid_uuid, sizeof(g_last_hid_uuid), &err);
            CFStringRef kr = mock_CFStringCreateWithCString(NULL, "hidReport", 0);
            const mock_cf_t *rdata = (const mock_cf_t *)mock_CFDictionaryGetValue(inCmd, kr);
            if (rdata && rdata->type_id == MOCK_CF_DATA && rdata->data_len == 1U) {
                if (rdata->data_val[0] == 0x01U) g_hid_zoom_in_presses++;
                else if (rdata->data_val[0] == 0x02U) g_hid_zoom_out_presses++;
                else if (rdata->data_val[0] == 0x00U) g_hid_zoom_releases++;
            }
            mock_CFRelease(kr);
        } else {
            g_alt_send_cmd_calls++;
            snprintf(g_last_cmd_type, sizeof(g_last_cmd_type), "%s", cmd_t);
            mock_CFDictionaryGetCString(inCmd, ku, g_last_cmd_uuid, sizeof(g_last_cmd_uuid), &err);
            g_last_cmd_params_display_uuid[0] = '\0';
            CFStringRef kp = mock_CFStringCreateWithCString(NULL, "params", 0);
            CFStringRef kdu = mock_CFStringCreateWithCString(NULL, "displayUUID", 0);
            CFDictionaryRef pdict = (CFDictionaryRef)mock_CFDictionaryGetValue(inCmd, kp);
            if (pdict) {
                mock_CFDictionaryGetCString(
                    pdict, kdu, g_last_cmd_params_display_uuid, sizeof(g_last_cmd_params_display_uuid), &err);
            }
            mock_CFRelease(kp);
            mock_CFRelease(kdu);
        }
        mock_CFRelease(kt);
        mock_CFRelease(ku);
    }
    return 0;
}

/* Reversible stream cipher + MAC mock matching libCoreUtils ChaCha20-Poly1305 (64B block buffering) & AES-CTR */
typedef struct {
    uint8_t key_byte;
    uint8_t nonce_byte;
    uint8_t aad_hash;
    uint8_t ct_hash;
    uint8_t tail_buf[64];
    size_t tail_len;
    size_t stream_pos;
} mock_chacha_t;

static uint8_t mock_chacha_keystream_byte(const mock_chacha_t *c, size_t pos) {
    return (uint8_t)(c->key_byte ^ (c->nonce_byte * 17U) ^ (uint8_t)(pos * 13U) ^ 0xA5U);
}

static int32_t mock_PairingSessionDeriveKey(
    void *sess, const char *salt, size_t slen, const char *info, size_t ilen, size_t klen, uint8_t *outKey
) {
    (void)sess; (void)info; (void)ilen;
    uint8_t acc = 0x5AU;
    for (size_t i = 0; i < slen; i++) acc ^= (uint8_t)salt[i];
    for (size_t i = 0; i < klen; i++) outKey[i] = (uint8_t)(acc + i);
    return 0;
}

static void mock_chacha_init(void *ctx, const uint8_t *key32, const uint8_t *nonce8) {
    mock_chacha_t *c = (mock_chacha_t *)ctx;
    memset(c, 0, sizeof(*c));
    c->key_byte = key32[0];
    c->nonce_byte = nonce8[0];
}

static void mock_chacha_aad(void *ctx, const void *aad, size_t len) {
    mock_chacha_t *c = (mock_chacha_t *)ctx;
    const uint8_t *p = (const uint8_t *)aad;
    for (size_t i = 0; i < len; i++) c->aad_hash = (uint8_t)((c->aad_hash * 33U) ^ p[i]);
}

/* Reproduces libCoreUtils.so!chacha20_update@0x3944c: emits ONLY full 64B blocks (`len & ~63U`),
 * buffers remaining `len & 63U` tail bytes in `c->tail_buf`, and returns `full_n`. */
static size_t mock_chacha_decrypt(void *ctx, const void *inPtr, size_t len, void *outPtr) {
    mock_chacha_t *c = (mock_chacha_t *)ctx;
    const uint8_t *in = (const uint8_t *)inPtr;
    uint8_t *out = (uint8_t *)outPtr;
    for (size_t i = 0; i < len; i++) {
        c->ct_hash = (uint8_t)((c->ct_hash * 31U) ^ in[i]);
    }
    size_t full_n = len & ~(size_t)63U;
    size_t rem_n = len & (size_t)63U;
    if (rem_n > 0) {
        memcpy(c->tail_buf, in + full_n, rem_n);
    }
    c->tail_len = rem_n;
    for (size_t i = 0; i < full_n; i++) {
        out[i] = (uint8_t)(in[i] ^ mock_chacha_keystream_byte(c, c->stream_pos++));
    }
    return full_n;
}

/* Reproduces libCoreUtils.so!chacha20_final@0x39548: flushes `c->tail_len` decrypted bytes to `outPtr`. */
static size_t mock_chacha_verify(void *ctx, void *outPtr, const uint8_t *tag16, int32_t *outErr) {
    mock_chacha_t *c = (mock_chacha_t *)ctx;
    uint8_t *out = (uint8_t *)outPtr;
    size_t fin_n = c->tail_len;
    for (size_t i = 0; i < fin_n; i++) {
        out[i] = (uint8_t)(c->tail_buf[i] ^ mock_chacha_keystream_byte(c, c->stream_pos++));
    }
    c->tail_len = 0;
    uint8_t expected0 = (uint8_t)(c->key_byte ^ c->nonce_byte ^ c->aad_hash ^ c->ct_hash ^ 0xCCU);
    *outErr = (tag16[0] == expected0) ? 0 : -6754;
    return fin_n;
}

static void mock_chacha_seal_for_test(
    const uint8_t *key32, const uint8_t *nonce8, const uint8_t *aad, size_t aad_len,
    const uint8_t *plain, size_t plain_len, uint8_t *out_ct_and_tag
) {
    mock_chacha_t c;
    mock_chacha_init(&c, key32, nonce8);
    mock_chacha_aad(&c, aad, aad_len);
    for (size_t i = 0; i < plain_len; i++) {
        uint8_t ct_b = (uint8_t)(plain[i] ^ mock_chacha_keystream_byte(&c, i));
        out_ct_and_tag[i] = ct_b;
        c.ct_hash = (uint8_t)((c.ct_hash * 31U) ^ ct_b);
    }
    memset(out_ct_and_tag + plain_len, 0, 16);
    out_ct_and_tag[plain_len] = (uint8_t)(c.key_byte ^ c.nonce_byte ^ c.aad_hash ^ c.ct_hash ^ 0xCCU);
}

static int32_t mock_SHA512_Init(void *ctx) {
    *(uint8_t *)ctx = 0x42U;
    return 0;
}
static int32_t mock_SHA512_Update(void *ctx, const void *in, size_t len) {
    uint8_t *st = (uint8_t *)ctx;
    const uint8_t *p = (const uint8_t *)in;
    for (size_t i = 0; i < len; i++) *st = (uint8_t)((*st * 31U) ^ p[i]);
    return 0;
}
static int32_t mock_SHA512_Final(uint8_t *out64, void *ctx) {
    uint8_t base = *(uint8_t *)ctx;
    for (int i = 0; i < 64; i++) out64[i] = (uint8_t)(base + i);
    return 0;
}
static int32_t mock_AES_CTR_Init(void *ctx, const uint8_t *k16, const uint8_t *iv16) {
    *(uint8_t *)ctx = (uint8_t)(k16[0] ^ iv16[0] ^ 0x3CU);
    return 0;
}
static int32_t mock_AES_CTR_Update(void *ctx, const void *in, size_t len, void *out) {
    uint8_t state = *(uint8_t *)ctx;
    const uint8_t *src = (const uint8_t *)in;
    uint8_t *dst = (uint8_t *)out;
    for (size_t i = 0; i < len; i++) {
        dst[i] = (uint8_t)(src[i] ^ state);
        state = (uint8_t)(state + 7U);
    }
    *(uint8_t *)ctx = state;
    return 0;
}
static void mock_AES_CTR_Final(void *ctx) {
    *(uint8_t *)ctx = 0;
}

/* Mock CarPlayProxy HTTPClient & GCD gAirPlayQueue -> Vehicle RTSP SETUP/TEARDOWN */
typedef struct {
    uint32_t magic;
    int32_t refcnt;
} mock_dispatch_queue_t;

static uint8_t g_ProxyInfos_mock[616];
static uint8_t g_PeerAddr_mock[28];
static uint8_t g_sessionAesKey_mock[20] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
static mock_cf_t g_dummy_client_obj = {MOCK_CF_BOOL, 0x7FFFFFFF, "", 99, {0}, 0, {0}, {0}, 0};
static void *g_AirPlayClient_mock = &g_dummy_client_obj;
static mock_dispatch_queue_t g_AirPlayQueue_obj = {0x64717565U, 1};
static void *g_AirPlayQueue_mock = &g_AirPlayQueue_obj;
static int g_dispatch_async_calls = 0;
static int g_last_socket_qos = -1;
static uint16_t g_car_listen_port = 0;
static int g_car_rtsp_setup_count = 0;
static int g_car_rtsp_teardown_count = 0;
static CFTypeRef g_car_setup_resp_holder = NULL;

static const char *mock_GetRtspURL(void) { return "rtsp://fe80::1/1234"; }

static void mock_dispatch_async_f(void *queue, void *ctx, void (*work)(void *)) {
    if (queue == &g_AirPlayQueue_obj && work != NULL) {
        g_dispatch_async_calls++;
        work(ctx);
    }
}

static int32_t mock_SocketSetQoS(int fd, int32_t inQoS) {
    (void)fd;
    g_last_socket_qos = inQoS;
    return 0;
}

static int32_t mock_HTTPClientGetPeerAddress(void *cli, void *sa, size_t maxLen, size_t *outLen) {
    (void)cli;
    if (maxLen < 16) return -1;
    memset(sa, 0, maxLen);
    uint16_t *u16 = (uint16_t *)sa;
    u16[0] = 2; /* AF_INET */
    if (outLen) *outLen = 16;
    return 0;
}

static int32_t mock_CreateHTTPRequestMsgWithPList(void **outMsg, const char *method, const char *url, CFDictionaryRef plist) {
    (void)url; (void)plist;
    /* Allocate 0x920-byte HTTPMessage buffer matching verified offsets +0x478, +0x49c, +0x4a0, +0x8e8, +0x8f0, +0x904 */
    uint8_t *m = (uint8_t *)calloc(1, 0x920);
    ((mock_cf_t *)m)->type_id = MOCK_CF_HTTP_MSG;
    m[0x10] = (uint8_t)method[0]; /* 'S' for SETUP, 'T' for TEARDOWN */
    *outMsg = m;
    return 0;
}

static int32_t mock_HTTPClientSendMessage(void *client, void *msg) {
    (void)client;
    uint8_t *m = (uint8_t *)msg;
    if (m[0x10] == 'S') {
        g_car_rtsp_setup_count++;
        if (g_car_setup_resp_holder) mock_CFRelease(g_car_setup_resp_holder);
        CFMutableDictionaryRef resp = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFMutableArrayRef arr = mock_CFArrayCreateMutable(NULL, 0, NULL);
        CFMutableDictionaryRef s0 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFStringRef ks = mock_CFStringCreateWithCString(NULL, "streams", 0);
        CFStringRef kp = mock_CFStringCreateWithCString(NULL, "dataPort", 0);
        mock_CFDictionarySetInt64(s0, kp, (int64_t)g_car_listen_port);
        mock_CFArrayAppendValue(arr, s0);
        mock_CFDictionarySetValue(resp, ks, arr);
        mock_CFRelease(s0); mock_CFRelease(arr); mock_CFRelease(ks); mock_CFRelease(kp);
        g_car_setup_resp_holder = resp;
        *(const void **)(m + 0x49CU) = &g_car_setup_resp_holder;
        *(size_t *)(m + 0x49CU + sizeof(void *)) = sizeof(void *);
    } else if (m[0x10] == 'T') {
        g_car_rtsp_teardown_count++;
    }
    *(int32_t *)(m + 0x8E8) = 0;
    *(int32_t *)(m + 0x478) = 200;
    void (*cb)(void *) = *(void (**)(void *))(m + 0x904);
    if (cb) cb(m);
    return 0;
}

/* Mock iAP2 callbacks (verified uint8_t return ABI at CarPlayProxy iap2_dev_recv_data@0x339dc..0x33a20) */
static uint8_t (*g_captured_wrapped_recv_cb)(void *, uint8_t *, uint32_t, uint8_t) = NULL;
static uint8_t (*g_last_create_dev_recv_cb)(void *, uint8_t *, uint32_t, uint8_t) = NULL;
static int g_orig_car_recv_calls = 0;
static int g_hidiap_recv_calls = 0;
static int g_mlogd_calls = 0;
static uint8_t g_last_sent_iap2[2048];
static uint32_t g_last_sent_iap2_len = 0;
static void *g_last_sent_iap2_link = NULL;
static uint8_t g_last_proxy_usb_pkt[512];
static uint32_t g_last_proxy_usb_len = 0;

static uint8_t mock_orig_car_iap2_recv(void *link, uint8_t *data, uint32_t len, uint8_t sess) {
    (void)link; (void)data; (void)len; (void)sess;
    g_orig_car_recv_calls++;
    return 1U;
}

static uint8_t mock_hidiap_iap2_recv(void *link, uint8_t *data, uint32_t len, uint8_t sess) {
    (void)link; (void)data; (void)len; (void)sess;
    g_hidiap_recv_calls++;
    return 1U;
}

static void *mock_CFBinaryPlistV0Create(CFTypeRef obj, size_t *outLen, int32_t *outErr) {
    (void)obj;
    static const char kStubBplist[] = "bplist00_mock_wireless_displays";
    void *buf = malloc(sizeof(kStubBplist));
    if (!buf) {
        if (outErr) *outErr = -6728;
        return NULL;
    }
    memcpy(buf, kStubBplist, sizeof(kStubBplist));
    if (outLen) *outLen = sizeof(kStubBplist);
    if (outErr) *outErr = 0;
    return buf;
}

static int mock_MLOGD(const char *tag, const char *fmt, ...) {
    (void)tag; (void)fmt;
    g_mlogd_calls++;
    return 0;
}

static void *mock_real_iAP2LinkRunLoopCreateDevice(
    void *p0, void *p1, void *p2, void *p3,
    void *recvCb, void *p5, void *p6, int8_t bVal, uint8_t maxPkt, uint8_t *buf
) {
    (void)p0; (void)p2; (void)p3; (void)p5; (void)p6; (void)buf;
    if (bVal != -1 || maxPkt != 8U) {
        return NULL; /* Proves exact int8_t & uint8_t stack parameter ABI forwarding! */
    }
    g_last_create_dev_recv_cb = (uint8_t (*)(void *, uint8_t *, uint32_t, uint8_t))recvCb;
    if (p1 == NULL) {
        g_captured_wrapped_recv_cb = g_last_create_dev_recv_cb;
    }
    return (void *)(uintptr_t)0xCAFE1234U;
}

static int32_t mock_real_iAP2LinkDataReadyCommon(void *link, uint8_t *data, uint32_t len, uint8_t sess) {
    (void)link; (void)data; (void)len; (void)sess;
    return 0;
}

static uint8_t mock_real_iAP2LinkQueueSendData(
    void *link, const uint8_t *payload, uint32_t payloadLen, uint8_t sess, void *ctx, void *cb
) {
    (void)sess; (void)ctx; (void)cb;
    g_last_sent_iap2_link = link;
    g_last_sent_iap2_len = (payloadLen <= sizeof(g_last_sent_iap2)) ? payloadLen : 0;
    if (g_last_sent_iap2_len > 0) memcpy(g_last_sent_iap2, payload, g_last_sent_iap2_len);
    return 1U;
}

static void mock_iap2_send_message_to_proxy_usb(const uint8_t *data, uint32_t len, int32_t session_type) {
    if (session_type == 0 && len <= sizeof(g_last_proxy_usb_pkt)) {
        memcpy(g_last_proxy_usb_pkt, data, len);
        g_last_proxy_usb_len = len;
    }
}

void *dlsym(void *handle, const char *symbol) {
    (void)handle;
    if (strcmp(symbol, "gProxyInfos") == 0) return g_ProxyInfos_mock;
    if (strcmp(symbol, "gPeerAddr") == 0) return g_PeerAddr_mock;
    if (strcmp(symbol, "gAirPlayClient") == 0) return &g_AirPlayClient_mock;
    if (strcmp(symbol, "gAirPlayQueue") == 0) return &g_AirPlayQueue_mock;
    if (strcmp(symbol, "sessionAesKey") == 0) return g_sessionAesKey_mock;
    if (strcmp(symbol, "CFBinaryPlistV0CreateWithData") == 0) return (void *)&mock_real_CFBinaryPlistV0CreateWithData;
    if (strcmp(symbol, "AirPlayReceiverServerPlatformCopyProperty") == 0)
        return (void *)&mock_real_AirPlayReceiverServerPlatformCopyProperty;
    if (strcmp(symbol, "AirPlayCopyServerInfo") == 0) return (void *)&mock_real_AirPlayCopyServerInfo;
    if (strcmp(symbol, "AirPlayReceiverSessionSetup") == 0) return (void *)&mock_real_AirPlayReceiverSessionSetup;
    if (strcmp(symbol, "AirPlayReceiverSessionTearDown") == 0) return (void *)&mock_real_AirPlayReceiverSessionTearDown;
    if (strcmp(symbol, "AirPlayReceiverSessionForceKeyFrame") == 0)
        return (void *)&mock_real_AirPlayReceiverSessionForceKeyFrame;
    if (strcmp(symbol, "AirPlayReceiverSessionSendCommand") == 0)
        return (void *)&mock_AirPlayReceiverSessionSendCommand;
    if (strcmp(symbol, "iAP2LinkRunLoopCreateDevice") == 0) return (void *)&mock_real_iAP2LinkRunLoopCreateDevice;
    if (strcmp(symbol, "_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh") == 0)
        return (void *)&mock_real_iAP2LinkDataReadyCommon;
    if (strcmp(symbol, "iAP2LinkQueueSendData") == 0) return (void *)&mock_real_iAP2LinkQueueSendData;

    if (strcmp(symbol, "CFBinaryPlistV0Create") == 0) return (void *)&mock_CFBinaryPlistV0Create;
    if (strcmp(symbol, "CFRelease") == 0) return (void *)&mock_CFRelease;
    if (strcmp(symbol, "CFRetain") == 0) return (void *)&mock_CFRetain;
    if (strcmp(symbol, "CFGetTypeID") == 0) return (void *)&mock_CFGetTypeID;
    if (strcmp(symbol, "CFDictionaryGetTypeID") == 0) return (void *)&mock_CFDictionaryGetTypeID;
    if (strcmp(symbol, "CFArrayGetTypeID") == 0) return (void *)&mock_CFArrayGetTypeID;
    if (strcmp(symbol, "CFStringGetTypeID") == 0) return (void *)&mock_CFStringGetTypeID;
    if (strcmp(symbol, "CFPropertyListCreateDeepCopy") == 0) return (void *)&mock_CFPropertyListCreateDeepCopy;
    if (strcmp(symbol, "CFStringCreateWithCString") == 0) return (void *)&mock_CFStringCreateWithCString;
    if (strcmp(symbol, "CFStringGetOrCopyCStringUTF8") == 0) return (void *)&mock_CFStringGetOrCopyCStringUTF8;
    if (strcmp(symbol, "CFArrayGetCount") == 0) return (void *)&mock_CFArrayGetCount;
    if (strcmp(symbol, "CFArrayGetValueAtIndex") == 0) return (void *)&mock_CFArrayGetValueAtIndex;
    if (strcmp(symbol, "CFArrayCreateMutable") == 0) return (void *)&mock_CFArrayCreateMutable;
    if (strcmp(symbol, "CFArrayCreateMutableCopy") == 0) return (void *)&mock_CFArrayCreateMutableCopy;
    if (strcmp(symbol, "CFArrayAppendValue") == 0) return (void *)&mock_CFArrayAppendValue;
    if (strcmp(symbol, "CFArrayAppendCString") == 0) return (void *)&mock_CFArrayAppendCString;
    if (strcmp(symbol, "CFArrayRemoveValueAtIndex") == 0) return (void *)&mock_CFArrayRemoveValueAtIndex;
    if (strcmp(symbol, "CFDictionaryGetValue") == 0) return (void *)&mock_CFDictionaryGetValue;
    if (strcmp(symbol, "CFDictionaryGetInt64") == 0) return (void *)&mock_CFDictionaryGetInt64;
    if (strcmp(symbol, "CFDictionaryGetCString") == 0) return (void *)&mock_CFDictionaryGetCString;
    if (strcmp(symbol, "CFDictionaryCreateMutable") == 0) return (void *)&mock_CFDictionaryCreateMutable;
    if (strcmp(symbol, "CFDictionaryCreateMutableCopy") == 0) return (void *)&mock_CFDictionaryCreateMutableCopy;
    if (strcmp(symbol, "CFDictionarySetValue") == 0) return (void *)&mock_CFDictionarySetValue;
    if (strcmp(symbol, "CFDictionarySetInt64") == 0) return (void *)&mock_CFDictionarySetInt64;
    if (strcmp(symbol, "CFDictionarySetCString") == 0) return (void *)&mock_CFDictionarySetCString;
    if (strcmp(symbol, "CFDictionarySetData") == 0) return (void *)&mock_CFDictionarySetData;
    if (strcmp(symbol, "kCFLArrayCallBacksCFLTypes") == 0) return &g_dummy_cb_arr;
    if (strcmp(symbol, "kCFLDictionaryKeyCallBacksCFLTypes") == 0) return &g_dummy_cb_dk;
    if (strcmp(symbol, "kCFLDictionaryValueCallBacksCFLTypes") == 0) return &g_dummy_cb_dv;
    if (strcmp(symbol, "kCFLBooleanTrue") == 0) return &g_kCFLBooleanTrue;

    if (strcmp(symbol, "PairingSessionDeriveKey") == 0) return (void *)&mock_PairingSessionDeriveKey;
    if (strcmp(symbol, "AES_CTR_Init") == 0) return (void *)&mock_AES_CTR_Init;
    if (strcmp(symbol, "AES_CTR_Update") == 0) return (void *)&mock_AES_CTR_Update;
    if (strcmp(symbol, "AES_CTR_Final") == 0) return (void *)&mock_AES_CTR_Final;
    if (strcmp(symbol, "SHA512_Init_compat") == 0) return (void *)&mock_SHA512_Init;
    if (strcmp(symbol, "SHA512_Update_compat") == 0) return (void *)&mock_SHA512_Update;
    if (strcmp(symbol, "SHA512_Final_compat") == 0) return (void *)&mock_SHA512_Final;
    if (strcmp(symbol, "chacha20_poly1305_init_64x64") == 0) return (void *)&mock_chacha_init;
    if (strcmp(symbol, "chacha20_poly1305_add_aad") == 0) return (void *)&mock_chacha_aad;
    if (strcmp(symbol, "chacha20_poly1305_decrypt") == 0) return (void *)&mock_chacha_decrypt;
    if (strcmp(symbol, "chacha20_poly1305_verify") == 0) return (void *)&mock_chacha_verify;

    if (strcmp(symbol, "CreateHTTPRequestMsgWithPList") == 0) return (void *)&mock_CreateHTTPRequestMsgWithPList;
    if (strcmp(symbol, "HTTPClientSendMessage") == 0) return (void *)&mock_HTTPClientSendMessage;
    if (strcmp(symbol, "HTTPClientGetPeerAddress") == 0) return (void *)&mock_HTTPClientGetPeerAddress;
    if (strcmp(symbol, "SocketSetQoS") == 0) return (void *)&mock_SocketSetQoS;
    if (strcmp(symbol, "dispatch_async_f") == 0) return (void *)&mock_dispatch_async_f;
    if (strcmp(symbol, "GetRtspURL") == 0) return (void *)&mock_GetRtspURL;
    if (strcmp(symbol, "iap2_dev_recv_data") == 0) return (void *)&mock_orig_car_iap2_recv;
    if (strcmp(symbol, "MLOGD") == 0) return (void *)&mock_MLOGD;
    if (strcmp(symbol, "iap2_send_message_to_proxy_usb") == 0) return (void *)&mock_iap2_send_message_to_proxy_usb;
    return NULL;
}

#define ASSERT_TRUE(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__); return 1; } \
} while (0)

int main(void) {
    /* 1. Verify constructor scrubbed LD_PRELOAD */
    ASSERT_TRUE(g_unsetenv_ld_preload_calls >= 1, "constructor must call unsetenv(LD_PRELOAD)");

    /* 2. Test Hook 1 + Hook 2: non-dict plist safety + dual-display capture + extendedFeatures dedup */
    CFMutableArrayRef non_dict = mock_CFArrayCreateMutable(NULL, 0, NULL);
    CFTypeRef nd_ptr = non_dict;
    int32_t err = 0;
    CFTypeRef nd_out = CFBinaryPlistV0CreateWithData(&nd_ptr, sizeof(nd_ptr), &err);
    ASSERT_TRUE(nd_out != NULL && err == 0, "non-dict plist must not crash Hook 1");
    mock_CFRelease(nd_out);
    mock_CFRelease(non_dict);

    CFMutableDictionaryRef car_info = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
    CFMutableArrayRef car_disps = mock_CFArrayCreateMutable(NULL, 0, NULL);
    CFMutableDictionaryRef d0 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
    CFMutableDictionaryRef d1 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
    CFStringRef k_uuid = mock_CFStringCreateWithCString(NULL, "uuid", 0);
    CFStringRef k_w = mock_CFStringCreateWithCString(NULL, "widthPixels", 0);
    CFStringRef k_h = mock_CFStringCreateWithCString(NULL, "heightPixels", 0);
    CFStringRef k_disps = mock_CFStringCreateWithCString(NULL, "displays", 0);
    CFStringRef k_modes = mock_CFStringCreateWithCString(NULL, "modes", 0);
    CFStringRef k_ext = mock_CFStringCreateWithCString(NULL, "extendedFeatures", 0);

    mock_CFDictionarySetInt64(d0, k_w, 748);
    mock_CFDictionarySetInt64(d0, k_h, 840);
    mock_CFDictionarySetCString(d1, k_uuid, "volvo-dim-du1-alt-uuid", (size_t)-1);
    mock_CFDictionarySetInt64(d1, k_w, 640);
    mock_CFDictionarySetInt64(d1, k_h, 384);
    CFStringRef k_init_url = mock_CFStringCreateWithCString(NULL, "initialURL", 0);
    CFStringRef k_init_va = mock_CFStringCreateWithCString(NULL, "initialViewArea", 0);
    CFStringRef k_fps = mock_CFStringCreateWithCString(NULL, "maxFPS", 0);
    CFStringRef k_dirty_type = mock_CFStringCreateWithCString(NULL, "type", 0);
    CFStringRef k_dirty_edid = mock_CFStringCreateWithCString(NULL, "EDID", 0);
    CFStringRef k_pid = mock_CFStringCreateWithCString(NULL, "primaryInputDevice", 0);
    CFStringRef k_va = mock_CFStringCreateWithCString(NULL, "viewAreas", 0);
    CFStringRef k_sa = mock_CFStringCreateWithCString(NULL, "safeArea", 0);
    CFStringRef k_vinfo = mock_CFStringCreateWithCString(NULL, "vehicleInformation", 0);
    CFStringRef k_en_feat = mock_CFStringCreateWithCString(NULL, "enabledFeatures", 0);

    /* Raw vehicle displays matching Volvo S90 `car_info_last.bplist` + dirty private keys ("EDID", FPS=60 on d1) */
    mock_CFDictionarySetValue(d0, k_pid, &g_cf_true);
    mock_CFDictionarySetInt64(d1, k_dirty_type, 111);
    mock_CFDictionarySetInt64(d1, k_fps, 60);
    mock_CFDictionarySetInt64(d1, k_dirty_edid, 999);
    mock_CFDictionarySetValue(d1, k_pid, &g_cf_true); /* Must be stripped from non-HID displays[1]! */
    mock_CFDictionarySetCString(
        d1, k_init_url, "maps:/car/instrumentcluster?showETA=yes&maneuverLayout=topAligned", (size_t)-1);
    mock_CFArrayAppendValue(car_disps, d0);
    mock_CFArrayAppendValue(car_disps, d1);
    CFMutableArrayRef car_ext = mock_CFArrayCreateMutable(NULL, 0, NULL);
    mock_CFArrayAppendCString(car_ext, "altScreen", (size_t)-1); /* Pre-existing to test dedup! */
    mock_CFArrayAppendCString(car_ext, "enhancedSiri", (size_t)-1);
    mock_CFArrayAppendCString(car_ext, "enhancedRequestCarUI", (size_t)-1); /* Unsupported -> must be stripped! */

    mock_CFDictionarySetValue(car_info, k_disps, car_disps);
    mock_CFDictionarySetValue(car_info, k_modes, car_disps);
    mock_CFDictionarySetValue(car_info, k_ext, car_ext);

    CFTypeRef ci_ptr = car_info;
    CFTypeRef parsed_info = CFBinaryPlistV0CreateWithData(&ci_ptr, sizeof(ci_ptr), &err);
    ASSERT_TRUE(parsed_info != NULL, "Hook 1 parsed car GET /info");
    mock_CFRelease(parsed_info);

    /* Case A (Dual-screen without viewAreas on displays[1]):
     * Keeps displays[0] as clean 8 stock keys, tags displays[1].type=111, strips EDID & displays[1].primaryInputDevice,
     * caps wireless displays[1].maxFPS <= 30, and injects root enabledFeatures=["altScreen"] in AirPlayCopyServerInfo! */
    g_mock_platform_prop_mode = 0;
    CFDictionaryRef srv_info_a = AirPlayCopyServerInfo(NULL, NULL, &err);
    ASSERT_TRUE(srv_info_a != NULL && err == 0, "Hook 9 AirPlayCopyServerInfo Case A");
    CFArrayRef ef_a = (CFArrayRef)mock_CFDictionaryGetValue(srv_info_a, k_en_feat);
    ASSERT_TRUE(ef_a != NULL && mock_CFArrayGetCount(ef_a) == 1,
                "Without viewAreas on displays[1], root enabledFeatures must be ['altScreen'] (count==1)!");
    CFArrayRef out_disps = (CFArrayRef)mock_CFDictionaryGetValue(srv_info_a, k_disps);
    ASSERT_TRUE(out_disps != NULL && mock_CFArrayGetCount(out_disps) == 2, "Hook 2 mode 0 must expose 2 displays");
    CFDictionaryRef clean_d0 = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(out_disps, 0);
    CFDictionaryRef clean_d1 = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(out_disps, 1);
    ASSERT_TRUE(mock_CFDictionaryGetValue(clean_d0, k_dirty_type) == NULL &&
                mock_CFDictionaryGetValue(clean_d0, k_va) == NULL,
                "displays[0] must keep exact 8 stock keys (no synthetic type=110 or synthetic viewAreas)");
    ASSERT_TRUE(mock_CFDictionaryGetInt64(clean_d1, k_dirty_type, &err) == 111 && err == 0,
                "Tier 0 dual-screen displays[1] MUST preserve type=111!");
    ASSERT_TRUE(mock_CFDictionaryGetValue(clean_d1, k_dirty_edid) == NULL &&
                mock_CFDictionaryGetValue(clean_d1, k_pid) == NULL,
                "Sanitizer must strip 'EDID' and 'primaryInputDevice' from non-HID displays[1]");
    ASSERT_TRUE(mock_CFDictionaryGetInt64(clean_d1, k_fps, &err) == 30 && err == 0,
                "Wireless displays[1] maxFPS must be capped to 30");
    ASSERT_TRUE(mock_CFDictionaryGetValue(clean_d1, k_va) == NULL,
                "No viewAreas attached when vehicle displays[1] had no viewAreas");
    CFArrayRef out_ext = (CFArrayRef)mock_CFDictionaryGetValue(srv_info_a, k_ext);
    ASSERT_TRUE(out_ext != NULL && mock_CFArrayGetCount(out_ext) == 2,
                "Without viewAreas on displays[1], extendedFeatures must ONLY advertise [altScreen, enhancedSiri]!");
    mock_CFRelease(srv_info_a);

    /* Case B (Vehicle displays[1] carries viewAreas with dirty "uuid" & CFBoolean safeArea=true):
     * Sanitizer MUST strip bogus "uuid" from viewAreas[0], convert safeArea to 4-key CFDictionary,
     * keep displays[0] as clean 8 stock keys (matching Volvo S90 car_info_last.bplist), and inject
     * root enabledFeatures=["altScreen", "viewAreas"] in BOTH AirPlayCopyServerInfo AND Phase-1 SETUP! */
    CFMutableArrayRef d1_va_arr = mock_CFArrayCreateMutable(NULL, 0, NULL);
    CFMutableDictionaryRef d1_va0 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
    mock_CFDictionarySetCString(d1_va0, k_uuid, "bogus-va-uuid-must-be-stripped", (size_t)-1);
    mock_CFDictionarySetInt64(d1_va0, k_w, 640);
    mock_CFDictionarySetInt64(d1_va0, k_h, 384);
    mock_CFDictionarySetValue(d1_va0, k_sa, &g_cf_true); /* Dirty Boolean safeArea! */
    mock_CFArrayAppendValue(d1_va_arr, d1_va0);
    mock_CFDictionarySetInt64(d1, k_init_va, 0);
    mock_CFDictionarySetValue(d1, k_va, d1_va_arr);
    mock_CFRelease(d1_va0);
    mock_CFRelease(d1_va_arr);

    parsed_info = CFBinaryPlistV0CreateWithData(&ci_ptr, sizeof(ci_ptr), &err);
    mock_CFRelease(parsed_info);

    /* Mode 1: Real V4.0.4_0913 [gProxyInfos+0xc8/+0xbc] already returns 2 displays & extendedFeatures! */
    g_mock_platform_prop_mode = 1;
    CFDictionaryRef srv_info_b = AirPlayCopyServerInfo(NULL, NULL, &err);
    ASSERT_TRUE(srv_info_b != NULL && err == 0, "Hook 9 AirPlayCopyServerInfo Case B");
    CFArrayRef ef_b = (CFArrayRef)mock_CFDictionaryGetValue(srv_info_b, k_en_feat);
    ASSERT_TRUE(ef_b != NULL && mock_CFArrayGetCount(ef_b) == 2,
                "Tier 0 AirPlayCopyServerInfo MUST inject root enabledFeatures=['altScreen', 'viewAreas']!");
    out_disps = (CFArrayRef)mock_CFDictionaryGetValue(srv_info_b, k_disps);
    ASSERT_TRUE(out_disps != NULL && mock_CFArrayGetCount(out_disps) == 2,
                "Hook 2 mode 1 (real V4.0.4 2-display base_val) MUST NOT duplicate displays[1] into 3 displays!");
    clean_d0 = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(out_disps, 0);
    clean_d1 = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(out_disps, 1);
    ASSERT_TRUE(mock_CFDictionaryGetValue(clean_d0, k_dirty_type) == NULL &&
                mock_CFDictionaryGetValue(clean_d0, k_va) == NULL &&
                mock_CFDictionaryGetValue(clean_d0, k_init_va) == NULL,
                "displays[0] must match Volvo S90 car_info_last.bplist 8 stock keys (no synthetic type/viewAreas)!");

    ASSERT_TRUE(mock_CFDictionaryGetInt64(clean_d1, k_dirty_type, &err) == 111 && err == 0 &&
                mock_CFDictionaryGetInt64(clean_d1, k_init_va, &err) == 0 && err == 0,
                "displays[1] must preserve type=111 and initialViewArea=0!");
    {
        char out_url[160];
        mock_CFDictionaryGetCString(clean_d1, k_init_url, out_url, sizeof(out_url), &err);
        ASSERT_TRUE(err == 0 &&
                    strcmp(out_url, "maps:/car/instrumentcluster?showETA=no&showSpeedLimit=no&showCompass=no") == 0,
                    "displays[1].initialURL must default to tactical compact URL (showETA=no, no maneuverLayout squeeze)");
        CFStringRef k_hids = mock_CFStringCreateWithCString(NULL, "hidDevices", 0);
        CFStringRef k_du = mock_CFStringCreateWithCString(NULL, "displayUUID", 0);
        CFStringRef k_hdesc = mock_CFStringCreateWithCString(NULL, "hidDescriptor", 0);
        CFArrayRef hids_b = (CFArrayRef)mock_CFDictionaryGetValue(srv_info_b, k_hids);
        ASSERT_TRUE(hids_b != NULL && mock_CFArrayGetCount(hids_b) == 3,
                    "Tier 0 /info hidDevices must append 3rd virtual Cluster Zoom HID device");
        CFDictionaryRef zhid = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(hids_b, 2);
        char zuuid[96], zduuid[96];
        mock_CFDictionaryGetCString(zhid, k_uuid, zuuid, sizeof(zuuid), &err);
        mock_CFDictionaryGetCString(zhid, k_du, zduuid, sizeof(zduuid), &err);
        const mock_cf_t *zdesc = (const mock_cf_t *)mock_CFDictionaryGetValue(zhid, k_hdesc);
        ASSERT_TRUE(strcmp(zuuid, "b8000000-5056-4d41-8000-0000000000c1") == 0 &&
                    strcmp(zduuid, "volvo-dim-du1-alt-uuid") == 0 &&
                    zdesc != NULL && zdesc->type_id == MOCK_CF_DATA && zdesc->data_len == 28U &&
                    zdesc->data_val[0] == 0x05U && zdesc->data_val[1] == 0x0CU,
                    "Cluster Zoom HID must carry Apple MFi Consumer Page 0x0C AC Zoom In/Out descriptor bound to displays[1].uuid");
        mock_CFRelease(k_hids);
        mock_CFRelease(k_du);
        mock_CFRelease(k_hdesc);
    }
    CFArrayRef clean_d1_vas = (CFArrayRef)mock_CFDictionaryGetValue(clean_d1, k_va);
    ASSERT_TRUE(clean_d1_vas != NULL && mock_CFArrayGetCount(clean_d1_vas) == 1, "displays[1] viewAreas preserved");
    CFDictionaryRef clean_va0 = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(clean_d1_vas, 0);
    ASSERT_TRUE(mock_CFDictionaryGetValue(clean_va0, k_uuid) == NULL,
                "bogus 'uuid' inside displays[1].viewAreas[0] MUST be stripped!");
    CFTypeRef norm_sa = mock_CFDictionaryGetValue(clean_va0, k_sa);
    ASSERT_TRUE(norm_sa != NULL && mock_CFGetTypeID(norm_sa) == MOCK_CF_DICT,
                "dirty CFBoolean safeArea=true MUST be normalized into a 4-key CFDictionary!");
    out_ext = (CFArrayRef)mock_CFDictionaryGetValue(srv_info_b, k_ext);
    ASSERT_TRUE(out_ext != NULL && mock_CFArrayGetCount(out_ext) == 3,
                "With valid viewAreas, extendedFeatures must advertise [altScreen, viewAreas, enhancedSiri]!");
    mock_CFRelease(srv_info_b);

    /* Mode 2: Stripped 2-display base_val missing viewAreas/initialURL -> restores sanitized displays[1] */
    g_mock_platform_prop_mode = 2;
    out_disps = (CFArrayRef)AirPlayReceiverServerPlatformCopyProperty(NULL, 1, k_disps, NULL, &err);
    ASSERT_TRUE(out_disps != NULL && mock_CFArrayGetCount(out_disps) == 2, "Hook 2 mode 2 keeps count == 2");
    CFDictionaryRef replaced_d1 = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(out_disps, 1);
    ASSERT_TRUE(mock_CFDictionaryGetValue(replaced_d1, k_init_url) != NULL &&
                mock_CFDictionaryGetInt64(replaced_d1, k_dirty_type, &err) == 111 && err == 0,
                "Hook 2 mode 2 restores stripped displays[1] metadata including type=111");
    mock_CFRelease(out_disps);

    /* Phase-1 SETUP (`streams == NULL`) + 2-Attempt Wireless Handshake Guard Test (Tier 0 -> Tier 1):
     * Verify Phase-1 SETUP returns root enabledFeatures=['altScreen', 'viewAreas'] in Tier 0 without prematurely
     * latching g_wireless_info_tier_proven, AND if session aborts before Phase-2 SETUP(streams), Attempt 2
     * immediately degrades to Tier 1 pure stock single-screen (with NO enabledFeatures in /info or SETUP)! */
    {
        uint8_t abort_sess[0x500];
        memset(abort_sess, 0, sizeof(abort_sess));
        uint8_t ab_done = 0;

        CFMutableDictionaryRef p1_req = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFStringRef k_tp = mock_CFStringCreateWithCString(NULL, "timingProtocol", 0);
        mock_CFDictionarySetCString(p1_req, k_tp, "None", (size_t)-1);
        CFDictionaryRef p1_resp = NULL;
        ASSERT_TRUE(AirPlayReceiverSessionSetup(abort_sess, p1_req, &p1_resp) == 0 && p1_resp != NULL,
                    "Phase-1 SETUP (streams==NULL) in Tier 0");
        CFArrayRef p1_ef = (CFArrayRef)mock_CFDictionaryGetValue(p1_resp, k_en_feat);
        ASSERT_TRUE(p1_ef != NULL && mock_CFArrayGetCount(p1_ef) == 2,
                    "Phase-1 SETUP response MUST carry root enabledFeatures=['altScreen', 'viewAreas'] in Tier 0!");
        mock_CFRelease(p1_resp);

        /* Abort #1 before Phase-2 SETUP(streams) -> immediately advances to Tier 1 (pure stock 1-display)! */
        ASSERT_TRUE(AirPlayReceiverSessionTearDown(abort_sess, NULL, 0, &ab_done) == 0, "abort #1 TEARDOWN");
        g_mock_platform_prop_mode = 1;
        CFDictionaryRef t1_info = AirPlayCopyServerInfo(NULL, NULL, &err);
        ASSERT_TRUE(t1_info != NULL && err == 0, "Tier 1 AirPlayCopyServerInfo");
        ASSERT_TRUE(mock_CFDictionaryGetValue(t1_info, k_en_feat) == NULL &&
                    mock_CFDictionaryGetValue(t1_info, k_ext) == NULL,
                    "Tier 1 AirPlayCopyServerInfo MUST NOT expose enabledFeatures or extendedFeatures!");
        out_disps = (CFArrayRef)mock_CFDictionaryGetValue(t1_info, k_disps);
        ASSERT_TRUE(out_disps != NULL && mock_CFArrayGetCount(out_disps) == 1,
                    "Attempt 2 (Tier 1) MUST immediately degrade to 100% pure stock single-screen on same Wi-Fi handover!");
        CFDictionaryRef t1_d0 = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(out_disps, 0);
        ASSERT_TRUE(mock_CFDictionaryGetValue(t1_d0, k_dirty_type) == NULL &&
                    mock_CFDictionaryGetValue(t1_d0, k_va) == NULL &&
                    mock_CFDictionaryGetValue(t1_d0, k_init_va) == NULL,
                    "Tier 1 displays[0] must emit exact 8 stock keys (no type, no viewAreas, no initialViewArea)");
        {
            CFStringRef k_hids = mock_CFStringCreateWithCString(NULL, "hidDevices", 0);
            CFArrayRef t1_hids = (CFArrayRef)mock_CFDictionaryGetValue(t1_info, k_hids);
            ASSERT_TRUE(t1_hids != NULL && mock_CFArrayGetCount(t1_hids) == 2,
                        "Tier 1 single-screen fallback must keep stock 2 main-screen hidDevices only");
            mock_CFRelease(k_hids);
        }
        mock_CFRelease(t1_info);

        /* Phase-1 SETUP under Tier 1 must ALSO omit enabledFeatures (100% pure stock) */
        CFDictionaryRef t1_p1_resp = NULL;
        ASSERT_TRUE(AirPlayReceiverSessionSetup(abort_sess, p1_req, &t1_p1_resp) == 0 && t1_p1_resp != NULL,
                    "Phase-1 SETUP in Tier 1");
        ASSERT_TRUE(mock_CFDictionaryGetValue(t1_p1_resp, k_en_feat) == NULL,
                    "Tier 1 SETUP response must remain pure stock (no enabledFeatures)");
        ASSERT_TRUE(g_stock_phase1_setup_calls == 2, "Phase-1 SETUP invoked stock handler twice (Tier 0 + Tier 1)");
        mock_CFRelease(t1_p1_resp);
        mock_CFRelease(k_tp);
        mock_CFRelease(p1_req);

        CFTypeRef out_vinfo = AirPlayReceiverServerPlatformCopyProperty(NULL, 1, k_vinfo, NULL, &err);
        ASSERT_TRUE(out_vinfo == NULL && err == -6727, "Tier 1 suppresses vehicleInformation");

        /* Fresh vehicle GET /info re-arms Tier 0 cleanly, and reset mock teardown counter for Section 3 */
        parsed_info = CFBinaryPlistV0CreateWithData(&ci_ptr, sizeof(ci_ptr), &err);
        mock_CFRelease(parsed_info);
        CFDictionaryRef rearmed_info = AirPlayCopyServerInfo(NULL, NULL, &err);
        ASSERT_TRUE(rearmed_info != NULL && mock_CFDictionaryGetValue(rearmed_info, k_en_feat) != NULL,
                    "Fresh vehicle GET /info re-arms Tier 0 enabledFeatures cleanly");
        mock_CFRelease(rearmed_info);
        g_stock_teardown_calls = 0;
    }

    mock_CFRelease(k_init_url);
    mock_CFRelease(k_init_va);
    mock_CFRelease(k_fps);
    mock_CFRelease(k_dirty_type);
    mock_CFRelease(k_dirty_edid);
    mock_CFRelease(k_pid);
    mock_CFRelease(k_va);
    mock_CFRelease(k_sa);
    mock_CFRelease(k_vinfo);
    g_mock_platform_prop_mode = 0;

    /* 3. Test Hook 3 + Hook 4: 12 repeated streamType=111 SETUP -> H.264 relay -> partial/mixed TEARDOWN cycles */
    uint8_t fake_session[0x500];
    memset(fake_session, 0, sizeof(fake_session));
    int dummy_pairing = 1;
    *(void **)(fake_session + 0x3ECU) = &dummy_pairing;

    CFStringRef k_streams = mock_CFStringCreateWithCString(NULL, "streams", 0);
    CFStringRef k_type = mock_CFStringCreateWithCString(NULL, "type", 0);
    CFStringRef k_cid = mock_CFStringCreateWithCString(NULL, "streamConnectionID", 0);
    CFStringRef k_dp = mock_CFStringCreateWithCString(NULL, "dataPort", 0);
    CFStringRef k_sid = mock_CFStringCreateWithCString(NULL, "streamID", 0);

    /* Also verify Phase-2 non-111 stream SETUP (e.g. streamType == 110 alone) gets root enabledFeatures in Tier 0! */
    {
        CFMutableDictionaryRef req110 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFMutableArrayRef arr110 = mock_CFArrayCreateMutable(NULL, 0, NULL);
        CFMutableDictionaryRef s110 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        mock_CFDictionarySetInt64(s110, k_type, 110);
        mock_CFDictionarySetInt64(s110, k_cid, 99110);
        mock_CFArrayAppendValue(arr110, s110);
        mock_CFDictionarySetValue(req110, k_streams, arr110);
        CFDictionaryRef resp110 = NULL;
        ASSERT_TRUE(AirPlayReceiverSessionSetup(fake_session, req110, &resp110) == 0 && resp110 != NULL,
                    "Phase-2 non-111 (110) SETUP");
        CFArrayRef ef110 = (CFArrayRef)mock_CFDictionaryGetValue(resp110, k_en_feat);
        ASSERT_TRUE(ef110 != NULL && mock_CFArrayGetCount(ef110) == 2,
                    "Phase-2 non-111 (110) SETUP response MUST also carry root enabledFeatures in Tier 0!");
        mock_CFRelease(resp110);
        mock_CFRelease(s110);
        mock_CFRelease(arr110);
        mock_CFRelease(req110);
        g_stock_setup_calls = 0;
    }

    for (int cycle = 0; cycle < 12; cycle++) {
        int car_srv_fd = socket(2, 1, 0);
        uint16_t bind_addr[8] = {2, 0, 0, 0, 0, 0, 0, 0};
        bind(car_srv_fd, bind_addr, sizeof(bind_addr));
        listen(car_srv_fd, 2);
        uint32_t alen = sizeof(bind_addr);
        getsockname(car_srv_fd, bind_addr, &alen);
        g_car_listen_port = ntohs(bind_addr[1]);

        uint64_t cid = 1000ULL + (uint64_t)cycle;
        CFMutableDictionaryRef req = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFMutableArrayRef s_arr = mock_CFArrayCreateMutable(NULL, 0, NULL);
        if (cycle % 4 == 3) {
            /* Mixed 110 + 111 SETUP in single request */
            CFMutableDictionaryRef s110 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
            mock_CFDictionarySetInt64(s110, k_type, 110);
            mock_CFDictionarySetInt64(s110, k_cid, (int64_t)(cid + 5000));
            mock_CFArrayAppendValue(s_arr, s110);
            mock_CFRelease(s110);
        }
        CFMutableDictionaryRef s111 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        mock_CFDictionarySetInt64(s111, k_type, 111);
        mock_CFDictionarySetInt64(s111, k_cid, (int64_t)cid);
        mock_CFArrayAppendValue(s_arr, s111);
        mock_CFDictionarySetValue(req, k_streams, s_arr);
        mock_CFRelease(s111);
        mock_CFRelease(s_arr);

        CFDictionaryRef resp = NULL;
        int32_t src = AirPlayReceiverSessionSetup(fake_session, req, &resp);
        ASSERT_TRUE(src == 0 && resp != NULL, "SETUP 111 must succeed");
        CFArrayRef resp_ef = (CFArrayRef)mock_CFDictionaryGetValue(resp, k_en_feat);
        ASSERT_TRUE(resp_ef != NULL && mock_CFArrayGetCount(resp_ef) == 2,
                    "SETUP 111 (and mixed 110+111) response MUST carry root enabledFeatures=['altScreen','viewAreas']");

        int car_conn_fd = accept(car_srv_fd, NULL, NULL);
        ASSERT_TRUE(car_conn_fd >= 3, "bridge must connect to vehicle secondary dataPort");

        CFArrayRef r_streams = (CFArrayRef)mock_CFDictionaryGetValue(resp, k_streams);
        uint16_t box_port = 0;
        int64_t box_sid = 0;
        for (int32_t si = 0; si < mock_CFArrayGetCount(r_streams); si++) {
            CFDictionaryRef ri = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(r_streams, si);
            if (mock_CFDictionaryGetInt64(ri, k_type, &err) == 111) {
                box_port = (uint16_t)mock_CFDictionaryGetInt64(ri, k_dp, &err);
                box_sid = mock_CFDictionaryGetInt64(ri, k_sid, &err);
            }
        }
        ASSERT_TRUE(box_port > 0 && box_sid == 111, "response must advertise dataPort > 0 and streamID == 111");

        /* Connect simulated iPhone to box_port and push opcode=1 (avcC) + opcode=0 (encrypted H.264) */
        int iphone_fd = socket(2, 1, 0);
        uint16_t dst_addr[8] = {2, htons(box_port), 0, 0, 0, 0, 0, 0};
        ASSERT_TRUE(connect(iphone_fd, dst_addr, sizeof(dst_addr)) == 0, "iPhone TCP connect to box 111 port");

        /* Opcode 1: unencrypted avcC SPS/PPS */
        uint8_t hdr1[128];
        memset(hdr1, 0, sizeof(hdr1));
        hdr1[0] = 6; hdr1[4] = 1;
        const uint8_t avcc[6] = {0x01, 0x64, 0x00, 0x1E, 0xFF, 0xE1};
        write(iphone_fd, hdr1, 128);
        write(iphone_fd, avcc, 6);

        /* Opcode 0 Frame #1 (<64B partial block: 8B NAL, nonce = 0) */
        uint8_t key32[32];
        char salt[64];
        int slen = snprintf(salt, sizeof(salt), "DataStream-Salt%llu", (unsigned long long)cid);
        mock_PairingSessionDeriveKey(&dummy_pairing, salt, (size_t)slen, NULL, 0, 32, key32);

        const uint8_t plain_nal[8] = {0x00, 0x00, 0x00, 0x04, 0x65, 0x88, 0x84, (uint8_t)cycle};
        uint8_t hdr0[128];
        memset(hdr0, 0, sizeof(hdr0));
        hdr0[0] = 24; /* 8B ciphertext + 16B Poly1305 tag */
        hdr0[4] = 0;
        uint8_t nonce0[8] = {0};
        uint8_t enc_payload[24];
        mock_chacha_seal_for_test(key32, nonce0, hdr0, 128, plain_nal, 8, enc_payload);
        if (cycle == 11) {
            enc_payload[8] ^= 0xFFU; /* Inject corrupt AEAD tag on final cycle! */
        }
        write(iphone_fd, hdr0, 128);
        write(iphone_fd, enc_payload, 24);

        /* Opcode 0 Frame #2 (multi-block unaligned: 100B = 64B full block + 36B tail > 16B tag, nonce = 1) */
        uint8_t plain_nal_100[100];
        for (size_t bi = 0; bi < sizeof(plain_nal_100); bi++) {
            plain_nal_100[bi] = (uint8_t)((bi * 29U) ^ (uint8_t)(cycle + 0x41U));
        }
        if (cycle < 11) {
            uint8_t hdr0_b[128];
            memset(hdr0_b, 0, sizeof(hdr0_b));
            hdr0_b[0] = 116; /* 100B ciphertext + 16B Poly1305 tag */
            hdr0_b[4] = 0;
            uint8_t nonce1[8] = {1, 0, 0, 0, 0, 0, 0, 0};
            uint8_t enc_payload_b[116];
            mock_chacha_seal_for_test(key32, nonce1, hdr0_b, 128, plain_nal_100, 100, enc_payload_b);
            write(iphone_fd, hdr0_b, 128);
            write(iphone_fd, enc_payload_b, 116);
        }

        /* Read relayed frames on vehicle side and decrypt with vehicle AES-CTR key */
        struct mock_pollfd cpf = {car_conn_fd, 1, 0};
        ASSERT_TRUE(poll(&cpf, 1, 1000) > 0, "vehicle must receive opcode=1 avcC");
        uint8_t car_rx[280];
        ptrdiff_t r1 = read(car_conn_fd, car_rx, 134);
        ASSERT_TRUE(r1 == 134 && memcmp(car_rx + 128, avcc, 6) == 0, "opcode=1 avcC forwarded unencrypted");

        if (cycle < 11) {
            ASSERT_TRUE(poll(&cpf, 1, 1000) > 0, "vehicle must receive re-encrypted 8B opcode=0 H.264");
            ptrdiff_t r2 = read(car_conn_fd, car_rx, 136);
            ASSERT_TRUE(r2 == 136 && car_rx[0] == 8, "opcode=0 tag stripped to 8B plaintext length");
            /* Derive matching car AES-CTR key */
            uint64_t car_cid = cid ^ 0xA175C2EEULL;
            char lk[64], liv[64];
            uint8_t dk[64], div_b[64], sctx;
            int kl = snprintf(lk, sizeof(lk), "AirPlayStreamKey%llu", (unsigned long long)car_cid);
            int il = snprintf(liv, sizeof(liv), "AirPlayStreamIV%llu", (unsigned long long)car_cid);
            mock_SHA512_Init(&sctx); mock_SHA512_Update(&sctx, lk, (size_t)kl);
            mock_SHA512_Update(&sctx, g_sessionAesKey_mock, 16); mock_SHA512_Final(dk, &sctx);
            mock_SHA512_Init(&sctx); mock_SHA512_Update(&sctx, liv, (size_t)il);
            mock_SHA512_Update(&sctx, g_sessionAesKey_mock, 16); mock_SHA512_Final(div_b, &sctx);
            uint8_t car_aes;
            mock_AES_CTR_Init(&car_aes, dk, div_b);
            mock_AES_CTR_Update(&car_aes, car_rx + 128, 8, car_rx + 128);
            ASSERT_TRUE(memcmp(car_rx + 128, plain_nal, 8) == 0, "vehicle decrypted 8B H.264 matches iPhone NAL bit-for-bit");

            /* Read & verify 100B (64B + 36B tail) multi-block unaligned H.264 frame (stateful AES-CTR + nonce=1) */
            size_t got_b = 0;
            int loops_b = 0;
            while (got_b < 228 && loops_b < 40) {
                if (poll(&cpf, 1, 25) > 0) {
                    ptrdiff_t nb = read(car_conn_fd, car_rx + got_b, 228 - got_b);
                    if (nb > 0) got_b += (size_t)nb;
                }
                loops_b++;
            }
            ASSERT_TRUE(got_b == 228 && car_rx[0] == 100, "100B unaligned opcode=0 tag stripped to 100B");
            mock_AES_CTR_Update(&car_aes, car_rx + 128, 100, car_rx + 128);
            ASSERT_TRUE(memcmp(car_rx + 128, plain_nal_100, 100) == 0,
                        "vehicle decrypted 100B (64B+36B tail) H.264 matches iPhone NAL bit-for-bit");
        } else {
            Sleep(15); /* Corrupt tag on cycle 11 must be dropped without forwarding to vehicle */
            ASSERT_TRUE(read(car_conn_fd, car_rx, 136) == 0, "corrupt AEAD tag frame must never reach vehicle");
        }

        /* Partial TEARDOWN of streamType=111 ONLY: outDone MUST be set to 0 (main session stays alive!) */
        CFMutableDictionaryRef td_req = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFMutableArrayRef td_arr = mock_CFArrayCreateMutable(NULL, 0, NULL);
        CFMutableDictionaryRef td_111 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        mock_CFDictionarySetInt64(td_111, k_type, 111);
        mock_CFArrayAppendValue(td_arr, td_111);
        mock_CFDictionarySetValue(td_req, k_streams, td_arr);
        uint8_t done_flag = 1;
        ASSERT_TRUE(AirPlayReceiverSessionTearDown(fake_session, td_req, 0, &done_flag) == 0, "partial TEARDOWN 111");
        ASSERT_TRUE(done_flag == 0, "partial TEARDOWN 111 must set *outDone = 0 so main CarPlay stays alive");

        mock_CFRelease(td_111); mock_CFRelease(td_arr); mock_CFRelease(td_req);
        mock_CFRelease(resp);
        mock_CFRelease(req);
        close(iphone_fd);
        close(car_conn_fd);
        close(car_srv_fd);
    }

    /* Full session teardown (inReq == NULL) */
    uint8_t full_done = 0;
    ASSERT_TRUE(AirPlayReceiverSessionTearDown(fake_session, NULL, 0, &full_done) == 0 && full_done == 1, "full TEARDOWN");
    ASSERT_TRUE(g_stock_setup_calls == 3 && g_stock_teardown_calls == 1, "mixed SETUP & full TEARDOWN forwarded");
    ASSERT_TRUE(g_car_rtsp_setup_count == 12 && g_car_rtsp_teardown_count == 12, "12 paired car RTSP SETUP/TEARDOWNs");
    ASSERT_TRUE(g_dispatch_async_calls == 24, "12 SETUP + 12 TEARDOWN serialized onto gAirPlayQueue via dispatch_async_f");
    ASSERT_TRUE(g_last_socket_qos == 12, "car_fd configured with SocketSetQoS(fd, 12) kSocketQoS_Video");
    ASSERT_TRUE(g_hid_send_report_calls == 22 && g_hid_zoom_in_presses == 11 && g_hid_zoom_releases == 11 &&
                strcmp(g_last_hid_uuid, "b8000000-5056-4d41-8000-0000000000c1") == 0,
                "11 valid IDR+P cycles must each dispatch paired AC Zoom In press(0x01) + release(0x00) hidSendReport");
    ASSERT_TRUE(count_open_vfds() == 0, "zero leaked virtual file descriptors after 12 cycles");

    /* 3b. Test Hook 8 (ForceKeyFrame), Stale-Session TEARDOWN Isolation, Sticky/Fragmented Framing & 111 Watchdog */
    {
        uint8_t stale_session[0x500];
        memset(stale_session, 0, sizeof(stale_session));
        int car_srv_fd = socket(2, 1, 0);
        uint16_t bind_addr[8] = {2, 0, 0, 0, 0, 0, 0, 0};
        bind(car_srv_fd, bind_addr, sizeof(bind_addr));
        listen(car_srv_fd, 2);
        uint32_t alen = sizeof(bind_addr);
        getsockname(car_srv_fd, bind_addr, &alen);
        g_car_listen_port = ntohs(bind_addr[1]);

        CFMutableDictionaryRef req = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFMutableArrayRef s_arr = mock_CFArrayCreateMutable(NULL, 0, NULL);
        CFMutableDictionaryRef s111 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        mock_CFDictionarySetInt64(s111, k_type, 111);
        mock_CFDictionarySetInt64(s111, k_cid, 2027);
        mock_CFArrayAppendValue(s_arr, s111);
        mock_CFDictionarySetValue(req, k_streams, s_arr);
        mock_CFRelease(s111);
        mock_CFRelease(s_arr);

        CFDictionaryRef resp = NULL;
        ASSERT_TRUE(AirPlayReceiverSessionSetup(fake_session, req, &resp) == 0 && resp != NULL, "watchdog SETUP 111");
        int car_conn_fd = accept(car_srv_fd, NULL, NULL);
        ASSERT_TRUE(car_conn_fd >= 3, "vehicle connected for watchdog test");

        CFArrayRef r_streams = (CFArrayRef)mock_CFDictionaryGetValue(resp, k_streams);
        CFDictionaryRef ri0 = (CFDictionaryRef)mock_CFArrayGetValueAtIndex(r_streams, 0);
        uint16_t box_port = (uint16_t)mock_CFDictionaryGetInt64(ri0, k_dp, &err);
        int iphone_fd = socket(2, 1, 0);
        uint16_t dst_addr[8] = {2, htons(box_port), 0, 0, 0, 0, 0, 0};
        ASSERT_TRUE(connect(iphone_fd, dst_addr, sizeof(dst_addr)) == 0, "iPhone connected for watchdog test");

        /* Hook 8: ForceKeyFrame on active session dispatches displays[1].uuid & params.displayUUID; stale session does not */
        g_stock_force_kf_calls = 0;
        g_alt_send_cmd_calls = 0;
        g_last_cmd_type[0] = '\0';
        g_last_cmd_uuid[0] = '\0';
        g_last_cmd_params_display_uuid[0] = '\0';
        ASSERT_TRUE(AirPlayReceiverSessionForceKeyFrame(fake_session, NULL, NULL) == 0, "Hook 8 active session");
        ASSERT_TRUE(g_stock_force_kf_calls == 1 && g_alt_send_cmd_calls == 1, "Hook 8 called stock + SendCommand");
        ASSERT_TRUE(strcmp(g_last_cmd_type, "forceKeyFrame") == 0, "Hook 8 command type == forceKeyFrame");
        ASSERT_TRUE(strcmp(g_last_cmd_uuid, "volvo-dim-du1-alt-uuid") == 0, "Hook 8 carries top-level uuid");
        ASSERT_TRUE(strcmp(g_last_cmd_params_display_uuid, "volvo-dim-du1-alt-uuid") == 0,
                    "Hook 8 carries params.displayUUID matching libAirPlay.so@0x1a328..0x1a660");

        ASSERT_TRUE(AirPlayReceiverSessionForceKeyFrame(stale_session, NULL, NULL) == 0, "Hook 8 stale session");
        ASSERT_TRUE(g_stock_force_kf_calls == 2 && g_alt_send_cmd_calls == 1, "stale session must not poke active 111");

        /* Proactive startup IDR starvation guard test (12 consecutive non-IDR P-frames nal_type=1 -> forceKeyFrame poke) */
        {
            uint8_t key32_wd[32];
            char salt_wd[64];
            int sl_wd = snprintf(salt_wd, sizeof(salt_wd), "DataStream-Salt%llu", 2027ULL);
            mock_PairingSessionDeriveKey(&dummy_pairing, salt_wd, (size_t)sl_wd, NULL, 0, 32, key32_wd);
            const uint8_t p_nal[8] = {0x00, 0x00, 0x00, 0x04, 0x41, 0x9A, 0x11, 0x22}; /* nal_type == 1 (non-IDR) */
            int before_p_pokes = g_alt_send_cmd_calls;
            struct mock_pollfd drain_pf = {car_conn_fd, 1, 0};
            uint8_t drain_buf[256];
            for (uint64_t pn = 0; pn < 12ULL; pn++) {
                uint8_t phdr[128];
                memset(phdr, 0, sizeof(phdr));
                phdr[0] = 24;
                phdr[4] = 0;
                uint8_t pnonce[8] = {(uint8_t)pn, 0, 0, 0, 0, 0, 0, 0};
                uint8_t penc[24];
                mock_chacha_seal_for_test(key32_wd, pnonce, phdr, 128, p_nal, 8, penc);
                write(iphone_fd, phdr, 128);
                write(iphone_fd, penc, 24);
                if (poll(&drain_pf, 1, 50) > 0) {
                    (void)read(car_conn_fd, drain_buf, 136);
                }
            }
            int wait_p = 0;
            while (g_alt_send_cmd_calls == before_p_pokes && wait_p < 40) {
                if (poll(&drain_pf, 1, 10) > 0) {
                    (void)read(car_conn_fd, drain_buf, 136);
                }
                Sleep(5);
                wait_p++;
            }
            ASSERT_TRUE(g_alt_send_cmd_calls == before_p_pokes + 1 &&
                        strcmp(g_last_cmd_params_display_uuid, "volvo-dim-du1-alt-uuid") == 0,
                        "12 initial non-IDR P-frames must trigger proactive forceKeyFrame(params.displayUUID)");
            /* Drain any remaining bytes from the 12 P-frames before the AVCC_A/AVCC_B framing check */
            while (poll(&drain_pf, 1, 10) > 0) {
                if (read(car_conn_fd, drain_buf, sizeof(drain_buf)) <= 0) break;
            }
        }

        /* Stale-session TEARDOWN race: old session teardown MUST NOT kill fake_session's live 111 relay */
        uint8_t stale_done = 0;
        ASSERT_TRUE(AirPlayReceiverSessionTearDown(stale_session, NULL, 0, &stale_done) == 0, "stale TEARDOWN");

        /* Opcode 4 (internal AirPlay screen no-op) MUST be absorbed locally like libAirPlay.so@0x1b7f8 */
        uint8_t hdr4[128];
        memset(hdr4, 0, sizeof(hdr4));
        hdr4[4] = 4;
        write(iphone_fd, hdr4, 128);

        /* Fragmented + coalesced (sticky) TCP framing check on live fake_session after stale TEARDOWN */
        uint8_t two_frames[134 * 2];
        memset(two_frames, 0, sizeof(two_frames));
        two_frames[0] = 6; two_frames[4] = 1;
        memcpy(two_frames + 128, "AVCC_A", 6);
        two_frames[134 + 0] = 6; two_frames[134 + 4] = 1;
        memcpy(two_frames + 134 + 128, "AVCC_B", 6);
        /* Split first 128B header at 61 bytes, then coalesce remainder of frame A + full frame B */
        write(iphone_fd, two_frames, 61);
        Sleep(5);
        write(iphone_fd, two_frames + 61, sizeof(two_frames) - 61);

        struct mock_pollfd cpf = {car_conn_fd, 1, 0};
        uint8_t rx_ab[268];
        size_t got_ab = 0;
        int wait_loops = 0;
        while (got_ab < sizeof(rx_ab) && wait_loops < 40) {
            if (poll(&cpf, 1, 20) > 0) {
                ptrdiff_t n = read(car_conn_fd, rx_ab + got_ab, sizeof(rx_ab) - got_ab);
                if (n > 0) got_ab += (size_t)n;
            }
            wait_loops++;
        }
        ASSERT_TRUE(got_ab == sizeof(rx_ab), "live 111 survived stale TEARDOWN & reassembled fragmented/coalesced frames");
        ASSERT_TRUE(memcmp(rx_ab + 128, "AVCC_A", 6) == 0 && memcmp(rx_ab + 134 + 128, "AVCC_B", 6) == 0,
                    "coalesced frame A & B payloads intact");

        /* Mid-stream stall watchdog: idle iphone_fd across >=3 quanta -> IDR poke + car TEARDOWN 111 */
        int prev_cmd_calls = g_alt_send_cmd_calls;
        int prev_car_td = g_car_rtsp_teardown_count;
        int wd_iters = 0;
        while (g_car_rtsp_teardown_count == prev_car_td && wd_iters < 150) {
            Sleep(15);
            wd_iters++;
        }
        ASSERT_TRUE(g_alt_send_cmd_calls >= prev_cmd_calls + 1, "watchdog 1st quantum poked forceKeyFrame IDR");
        ASSERT_TRUE(g_car_rtsp_teardown_count == prev_car_td + 1, "watchdog 3rd quantum sent car RTSP TEARDOWN 111");

        /* Subsequent session teardown cleans up without sending duplicate TEARDOWN 111 to vehicle */
        uint8_t wd_done = 0;
        ASSERT_TRUE(AirPlayReceiverSessionTearDown(fake_session, NULL, 0, &wd_done) == 0, "post-watchdog TEARDOWN");
        ASSERT_TRUE(g_car_rtsp_teardown_count == prev_car_td + 1, "must not duplicate car RTSP TEARDOWN 111");

        mock_CFRelease(resp);
        mock_CFRelease(req);
        close(iphone_fd);
        close(car_conn_fd);
        close(car_srv_fd);
        ASSERT_TRUE(count_open_vfds() == 0, "zero leaked VFDs after mid-stream stall watchdog fallback");
    }

    /* 4. Test Hook 5 + Hook 6 + Hook 7: HIDIAPSession non-clobbering, BT vs Wi-Fi 0x1D01 isolation & exact 0x520x */
    ASSERT_TRUE(g_mlogd_calls >= 1, "bridge_log must persist traces through MLOGD into app.log");
    void *rl = iAP2LinkRunLoopCreateDevice(
        NULL, NULL, NULL, NULL, (void *)&mock_orig_car_iap2_recv, NULL, NULL, (int8_t)-1, (uint8_t)8, NULL);
    ASSERT_TRUE(rl != NULL && g_captured_wrapped_recv_cb != NULL &&
                g_captured_wrapped_recv_cb != &mock_orig_car_iap2_recv,
                "Hook 5 wrapped ProxyIAP2 iap2_dev_recv_data & preserved int8_t/uint8_t stack args");

    /* Simulate HIDIAPSession::startSession@0x48fcc firing twice at 9.89s before USB Role Switch */
    for (int hi = 0; hi < 2; hi++) {
        void *hrl = iAP2LinkRunLoopCreateDevice(
            NULL, (void *)(uintptr_t)0x1234U, NULL, NULL, (void *)&mock_hidiap_iap2_recv,
            NULL, NULL, (int8_t)-1, (uint8_t)8, NULL);
        ASSERT_TRUE(hrl != NULL && g_last_create_dev_recv_cb == &mock_hidiap_iap2_recv,
                    "Hook 5 must NOT wrap HIDIAPSession recvDataCb");
    }

    void *car_link = (void *)(uintptr_t)0x11110000U;
    void *iphone_link = (void *)(uintptr_t)0x22220000U;
    void *bt_link = (void *)(uintptr_t)0x33330000U;
    /* Car sends 0x1D01 after USB Role Switch: Param 6 (0x5200), Param 7 (0x5201, 0x5202), Param 29 (8B) in 2 chunks,
     * with an interleaved Buffer/EA session packet (session == 2) in the middle! */
    uint8_t car_1d01[28] = {
        0x40, 0x40, 0x00, 28, 0x1D, 0x01,
        0x00, 0x06, 0x00, 0x06, 0x52, 0x00,
        0x00, 0x08, 0x00, 0x07, 0x52, 0x01, 0x52, 0x02,
        0x00, 0x08, 0x00, 29,   0xAA, 0xBB, 0xCC, 0xDD
    };
    uint8_t ea_raw_pkt[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    ASSERT_TRUE(g_captured_wrapped_recv_cb(car_link, car_1d01, 10, 1) == 1U,
                "wrapped_car_iap2_recv_cb must return uint8_t 1 (consumed) on chunk 1");
    ASSERT_TRUE(g_captured_wrapped_recv_cb(car_link, ea_raw_pkt, 4, 2) == 1U,
                "interleaved EA session==2 packet must return 1 without resetting session==1 reassembly");
    ASSERT_TRUE(g_captured_wrapped_recv_cb(car_link, car_1d01 + 10, 18, 1) == 1U,
                "wrapped_car_iap2_recv_cb must return uint8_t 1 on chunk 2");
    ASSERT_TRUE(g_orig_car_recv_calls == 3 && g_hidiap_recv_calls == 0,
                "Vehicle iAP2 packets must route exclusively to ProxyIAP2 iap2_dev_recv_data, never HIDIAP!");

    /* Simulate 2.8s real-car startup gap (app.log t=20.2s vs t=22.97s):
     * Vehicle sends 0x5200 StartRouteGuidanceUpdates BEFORE Wi-Fi iPhone CPIAP connects or sends 0x1D02! */
    g_last_sent_iap2_link = NULL;
    g_last_sent_iap2_len = 0;
    uint8_t pkt_5200_early[8] = {0x40, 0x40, 0x00, 8, 0x52, 0x00, 0, 1};
    ASSERT_TRUE(g_captured_wrapped_recv_cb(car_link, pkt_5200_early, 8, 1) == 1U, "early vehicle 0x5200 captured");
    ASSERT_TRUE(g_last_sent_iap2_len == 0, "early 0x5200 must be cached until Wi-Fi iPhone completes 0x1D02");

    /* BluetoothIAP2Session RFCOMM 0x1D00 + 0x1D01 (0x5703 Wi-Fi credentials only) + 0x1D02 must stay 100% untouched */
    uint8_t pkt_1d00[6] = {0x40, 0x40, 0x00, 0x06, 0x1D, 0x00};
    uint8_t pkt_1d02[6] = {0x40, 0x40, 0x00, 0x06, 0x1D, 0x02};
    ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(bt_link, pkt_1d00, 6, 1) == 0, "BT 0x1D00 pass-through");
    uint8_t bt_1d01[18] = {
        0x40, 0x40, 0x00, 18, 0x1D, 0x01,
        0x00, 0x06, 0x00, 0x06, 0x57, 0x03,
        0x00, 0x06, 0x00, 0x07, 0x57, 0x02
    };
    ASSERT_TRUE(iAP2LinkQueueSendData(bt_link, bt_1d01, 18, 1, NULL, NULL) == 1U, "bt_link 0x1D01 send");
    ASSERT_TRUE(g_last_sent_iap2_len == 18, "BluetoothIAP2Session 0x5703 0x1D01 must remain 100% untouched");
    g_last_sent_iap2_link = NULL;
    g_last_sent_iap2_len = 0;
    ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(bt_link, pkt_1d02, 6, 1) == 0, "BT 0x1D02 pass-through");
    ASSERT_TRUE(g_last_sent_iap2_len == 0, "BT 0x1D02 must NEVER steal or replay cached 0x5200");

    /* Verify sending Wi-Fi 0x1D01 on car_link is NOT modified */
    uint8_t stripped_1d01[18] = {
        0x40, 0x40, 0x00, 18, 0x1D, 0x01,
        0x00, 0x06, 0x00, 0x06, 0x41, 0x54,
        0x00, 0x06, 0x00, 0x07, 0x41, 0x55
    };
    ASSERT_TRUE(iAP2LinkQueueSendData(car_link, stripped_1d01, 18, 1, NULL, NULL) == 1U, "car_link send");
    ASSERT_TRUE(g_last_sent_iap2_len == 18, "car_link 0x1D01 must remain untouched");

    /* Verify CarPlayIAP2Session Wi-Fi 0x1D01 on iphone_link injects ONLY exact Volvo bits:
     * Param 6: +2B (0x5200), Param 7: +4B (0x5201, 0x5202; NOT 0x5203/0x5204!), Param 29: +8B => 18 + 14 = 32B */
    ASSERT_TRUE(iAP2LinkQueueSendData(iphone_link, stripped_1d01, 18, 3, NULL, NULL) == 1U, "iphone_link send");
    ASSERT_TRUE(g_last_sent_iap2_len == 32, "Wi-Fi 0x1D01 must mirror exact Volvo 0x520x bitmasks + Param 29 (+14B)");

    /* Wi-Fi iPhone responds with 0x1D02 (IdentificationAccepted) -> cached early 0x5200 MUST replay automatically! */
    g_last_sent_iap2_link = NULL;
    g_last_sent_iap2_len = 0;
    ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(iphone_link, pkt_1d02, 6, 3) == 0, "Wi-Fi 0x1D02");
    ASSERT_TRUE(g_last_sent_iap2_link == iphone_link && g_last_sent_iap2_len == 8 &&
                memcmp(g_last_sent_iap2, pkt_5200_early, 8) == 0,
                "cached early 0x5200 automatically replayed to Wi-Fi iPhone upon 0x1D02");

    /* Verify bt_link cannot inject rogue 0x5201 to vehicle once g_iphone_iap2_link is locked to Wi-Fi iphone_link */
    uint8_t pkt_5201[10] = {0x40, 0x40, 0x00, 10, 0x52, 0x01, 1, 2, 3, 4};
    ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(bt_link, pkt_5201, 10, 1) == 0, "bt_link 0x5201 ignored");
    ASSERT_TRUE(g_last_proxy_usb_len == 0, "bt_link must not forward 0x5201 to vehicle USB");

    /* Verify bidirectional 0x5201 (Wi-Fi iPhone -> Car) & live post-0x1D02 0x5200 (Car -> Wi-Fi iPhone) forwarding */
    ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(iphone_link, pkt_5201, 10, 3) == 1, "0x5201 intercepted");
    ASSERT_TRUE(g_last_proxy_usb_len == 10 && g_last_proxy_usb_pkt[5] == 0x01, "0x5201 forwarded to vehicle USB");

    g_last_sent_iap2_link = NULL;
    g_last_sent_iap2_len = 0;
    uint8_t pkt_5200_live[8] = {0x40, 0x40, 0x00, 8, 0x52, 0x00, 0, 2};
    g_captured_wrapped_recv_cb(car_link, pkt_5200_live, 8, 1);
    ASSERT_TRUE(g_last_sent_iap2_link == iphone_link && g_last_sent_iap2_len == 8 && g_last_sent_iap2[7] == 2,
                "live post-0x1D02 0x5200 forwarded immediately to Wi-Fi iPhone");

    /* Full AirPlay teardown clears stale g_iphone_iap2_link; Wi-Fi reconnect (0x1D01 -> 0x1D02) replays active 0x5200 */
    g_last_sent_iap2_link = NULL;
    g_last_sent_iap2_len = 0;
    uint8_t post_iap_done = 0;
    ASSERT_TRUE(AirPlayReceiverSessionTearDown(fake_session, NULL, 0, &post_iap_done) == 0, "teardown clears iPhone link");
    ASSERT_TRUE(iAP2LinkQueueSendData(iphone_link, stripped_1d01, 18, 3, NULL, NULL) == 1U, "Wi-Fi reconnect 0x1D01");
    g_last_sent_iap2_link = NULL;
    g_last_sent_iap2_len = 0;
    ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(iphone_link, pkt_1d02, 6, 3) == 0, "Wi-Fi reconnect 0x1D02");
    ASSERT_TRUE(g_last_sent_iap2_link == iphone_link && g_last_sent_iap2_len == 8 && g_last_sent_iap2[7] == 2,
                "Wi-Fi reconnect replays active vehicle 0x5200 upon 0x1D02");

    /* 5. Run 7 Advanced Tests:
     *    - Auto-negotiated bare `/map` preservation when vehicle S90DimAltScreen v1.1+ advertises `/map`
     *    - Stock Volvo S90 ADCL_iAP2 `0x1D01` (0 Param 29/30) -> Box-Originated `0x001E` + Auto-`0x5200`
     *    - Live `0x5201/0x5202/0x5204` -> 168-byte `S90TBT1` UDP `:55204` telemetry + local USB absorption
     *    - Dynamic Breathing Tactical Auto-Zoom (`<=280m` Zoom In `+3`, `>=1800m` Zoom Out `+1`, App-Switch Re-Anchor)
     *    - Two-Tier `0x1D03` (`IdentificationRejected`) Instant Same-Link Rollback Shield (`tier 0 -> 1 -> 2`) */
    {
        /* 5a. Clear prior session first, then test auto-negotiated bare `/map` initialURL preservation */
        uint8_t reset_done = 0;
        (void)AirPlayReceiverSessionTearDown(fake_session, NULL, 0, &reset_done);

        CFStringRef k_url_m = mock_CFStringCreateWithCString(NULL, "initialURL", 0);
        mock_CFDictionarySetCString(d1, k_url_m, "maps:/car/instrumentcluster/map", (size_t)-1);
        const void *car_info_m_holder = car_info;
        int32_t m_err = 0;
        CFTypeRef parsed_m = CFBinaryPlistV0CreateWithData(&car_info_m_holder, sizeof(car_info_m_holder), &m_err);
        ASSERT_TRUE(parsed_m != NULL && m_err == 0, "re-captured S90DimAltScreen v1.1 /map car /info");
        mock_CFRelease(parsed_m);
        g_mock_platform_prop_mode = 0;
        CFArrayRef w_disps_m = (CFArrayRef)AirPlayReceiverServerPlatformCopyProperty(NULL, 0, k_disps, NULL, &m_err);
        ASSERT_TRUE(w_disps_m != NULL && mock_CFArrayGetCount(w_disps_m) == 2, "2 displays in /map auto-negotiation");
        char eff_m_url[160];
        eff_m_url[0] = '\0';
        mock_CFDictionaryGetCString(
            (CFDictionaryRef)mock_CFArrayGetValueAtIndex(w_disps_m, 1), k_url_m, eff_m_url, sizeof(eff_m_url), &m_err);
        ASSERT_TRUE(strcmp(eff_m_url, "maps:/car/instrumentcluster/map") == 0,
                    "vehicle requesting maps:/car/instrumentcluster/map must have bare /map preserved for Micro-HUD");
        mock_CFRelease(w_disps_m);
        mock_CFRelease(k_url_m);

        /* 5b. Stock Volvo S90 ADCL_iAP2 0x1D01 (NO Param 29/30!) -> Box originates 0x001E + auto-0x5200 in Tier 0 */
        uint8_t volvo_stock_1d01[18] = {
            0x40, 0x40, 0x00, 18, 0x1D, 0x01,
            0x00, 0x06, 0x00, 0x06, 0x41, 0x54,
            0x00, 0x06, 0x00, 0x07, 0x41, 0x55
        };
        ASSERT_TRUE(g_captured_wrapped_recv_cb(car_link, volvo_stock_1d01, 18, 1) == 1U,
                    "captured stock Volvo S90 0x1D01 with 0 RouteGuidance params");

        g_last_sent_iap2_len = 0;
        ASSERT_TRUE(iAP2LinkQueueSendData(iphone_link, stripped_1d01, 18, 3, NULL, NULL) == 1U,
                    "box-originated RGI 0x1D01 sent to Wi-Fi iPhone");
        /* stripped_1d01 (18B) + Param 6 (+4B: 0x5200,0x5203) + Param 7 (+6B: 0x5201,0x5202,0x5204) + 0x001E (51B) = 79B */
        ASSERT_TRUE(g_last_sent_iap2_len == 79U &&
                    g_last_sent_iap2[28] == 0x00U && g_last_sent_iap2[29] == 51U &&
                    g_last_sent_iap2[30] == 0x00U && g_last_sent_iap2[31] == 0x1EU,
                    "box-originated RGI must inject Parameter 0x001E (30 = RouteGuidanceDisplayComponent) + 0x5200..0x5204");

        g_last_sent_iap2_link = NULL;
        g_last_sent_iap2_len = 0;
        ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(iphone_link, pkt_1d02, 6, 3) == 0,
                    "Wi-Fi iPhone 0x1D02 IdentificationAccepted for box-originated RGI");
        const uint8_t expected_auto_5200[6] = {0x40, 0x40, 0x00, 0x06, 0x52, 0x00};
        ASSERT_TRUE(g_last_sent_iap2_link == iphone_link && g_last_sent_iap2_len == 6 &&
                    memcmp(g_last_sent_iap2, expected_auto_5200, 6) == 0,
                    "box must auto-send 6-byte 0x5200 StartRouteGuidanceUpdates when stock Volvo car sent none");

        /* 5c. Spin up live streamType=111 relay and lock IDR so Dynamic Breathing Zoom + S90TBT1 UDP can be verified */
        int car_srv_fd = socket(2, 1, 0);
        uint16_t bind_addr[8] = {2, 0, 0, 0, 0, 0, 0, 0};
        bind(car_srv_fd, bind_addr, sizeof(bind_addr));
        listen(car_srv_fd, 2);
        uint32_t alen = sizeof(bind_addr);
        getsockname(car_srv_fd, bind_addr, &alen);
        g_car_listen_port = ntohs(bind_addr[1]);

        CFMutableDictionaryRef req = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        CFMutableArrayRef s_arr = mock_CFArrayCreateMutable(NULL, 0, NULL);
        CFMutableDictionaryRef s111 = mock_CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
        mock_CFDictionarySetInt64(s111, k_type, 111);
        mock_CFDictionarySetInt64(s111, k_cid, 7777);
        mock_CFArrayAppendValue(s_arr, s111);
        mock_CFDictionarySetValue(req, k_streams, s_arr);
        mock_CFRelease(s111);
        mock_CFRelease(s_arr);

        CFDictionaryRef resp = NULL;
        ASSERT_TRUE(AirPlayReceiverSessionSetup(fake_session, req, &resp) == 0 && resp != NULL, "Run 7 SETUP 111");
        int car_conn_fd = accept(car_srv_fd, NULL, NULL);
        CFArrayRef r_streams = (CFArrayRef)mock_CFDictionaryGetValue(resp, k_streams);
        uint16_t box_port = (uint16_t)mock_CFDictionaryGetInt64(
            (CFDictionaryRef)mock_CFArrayGetValueAtIndex(r_streams, 0), k_dp, &err);
        int iphone_fd = socket(2, 1, 0);
        uint16_t dst_addr[8] = {2, htons(box_port), 0, 0, 0, 0, 0, 0};
        ASSERT_TRUE(connect(iphone_fd, dst_addr, sizeof(dst_addr)) == 0, "Run 7 iPhone 111 connect");

        /* Send 2 encrypted IDR video frames (nal_type=5) + 6 P-frames so baseline zoom reaches +2 (frames #2 and #8) */
        uint8_t key32[32];
        char salt[64];
        int slen = snprintf(salt, sizeof(salt), "DataStream-Salt%llu", 7777ULL);
        mock_PairingSessionDeriveKey(&dummy_pairing, salt, (size_t)slen, NULL, 0, 32, key32);
        const uint8_t idr_nal[8] = {0x00, 0x00, 0x00, 0x04, 0x65, 0x88, 0x84, 0x01};
        struct mock_pollfd drain_pf = {car_conn_fd, 1, 0};
        uint8_t drain_buf[256];
        int base_in_before = g_hid_zoom_in_presses;
        int base_out_before = g_hid_zoom_out_presses;
        for (uint64_t fn = 0; fn < 8ULL; fn++) {
            uint8_t hdr0[128];
            memset(hdr0, 0, sizeof(hdr0));
            hdr0[0] = 24;
            hdr0[4] = 0;
            uint8_t nce[8] = {(uint8_t)fn, 0, 0, 0, 0, 0, 0, 0};
            uint8_t enc[24];
            mock_chacha_seal_for_test(key32, nce, hdr0, 128, idr_nal, 8, enc);
            write(iphone_fd, hdr0, 128);
            write(iphone_fd, enc, 24);
            if (poll(&drain_pf, 1, 50) > 0) {
                (void)read(car_conn_fd, drain_buf, 136);
            }
        }
        int w_base = 0;
        while ((g_hid_zoom_in_presses - base_in_before) < 2 && w_base < 40) {
            if (poll(&drain_pf, 1, 10) > 0) (void)read(car_conn_fd, drain_buf, 136);
            Sleep(5);
            w_base++;
        }
        ASSERT_TRUE((g_hid_zoom_in_presses - base_in_before) == 2, "initial IDR lock reached baseline zoom +2");

        /* Inject iAP2 0x5201 (active=1, dist=180m, app="Apple Maps") + 0x5202 (TurnRight=3) + 0x5204 (3 lanes):
         *   1) Must NOT leak undeclared 0x520x to stock Volvo USB ProxyIAP2!
         *   2) Must emit 168-byte S90TBT1 UDP datagram on port 55204!
         *   3) Dist 180m <= 280m must trigger Dynamic Breathing AC Zoom In (+2 -> +3)! */
        g_last_proxy_usb_len = 0;
        g_udp_packets_sent = 0;
        uint8_t tbt_5201_close[] = {
            0x40, 0x40, 0x00, 34, 0x52, 0x01,
            0x00, 0x05, 0x00, 0x01, 0x01,                   /* pid=1: route_state=1 (Active) */
            0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 180,  /* pid=6: maneuver_dist_m=180m */
            0x00, 0x0F, 0x00, 0x0F, 'A','p','p','l','e',' ','M','a','p','s', 0x00
        };
        uint8_t tbt_5202_right[] = {
            0x40, 0x40, 0x00, 19, 0x52, 0x02,
            0x00, 0x05, 0x00, 0x03, 0x03,                   /* pid=3: maneuver_type=3 (TurnRight) */
            0x00, 0x08, 0x00, 0x05, 'R','a','m','p', 0x00   /* pid=5: next_road="Ramp" */
        };
        uint8_t tbt_5204_lanes[] = {
            0x40, 0x40, 0x00, 42, 0x52, 0x04,
            /* Lane 0: status=0 (NotRecommended), angle=0 (Straight) */
            0x00, 12, 0x00, 0x02, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x03, /* malformed inner ignored? no: 6B angle */
            /* Let's encode exact valid sub-TLVs: 5B status + 6B angle = 11B + 4B outer = 15B per lane */
            0x00
        };
        (void)tbt_5204_lanes;
        uint8_t valid_5204[36] = {
            0x40, 0x40, 0x00, 36, 0x52, 0x04,
            /* Lane 0 (Left): status=0, angle=0 deg (Straight) */
            0x00, 15, 0x00, 0x02,
                0x00, 0x05, 0x00, 0x01, 0x00,
                0x00, 0x06, 0x00, 0x02, 0x00, 0x00,
            /* Lane 1 (Right Turn Recommended): status=2 (Preferred), angle=+90 deg (0x005A Right) */
            0x00, 15, 0x00, 0x02,
                0x00, 0x05, 0x00, 0x01, 0x02,
                0x00, 0x06, 0x00, 0x02, 0x00, 0x5A
        };
        ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(
                        iphone_link, tbt_5201_close, sizeof(tbt_5201_close), 3) == 1,
                    "box-originated 0x5201 consumed locally");
        ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(
                        iphone_link, tbt_5202_right, sizeof(tbt_5202_right), 3) == 1,
                    "box-originated 0x5202 consumed locally");
        ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(
                        iphone_link, valid_5204, sizeof(valid_5204), 3) == 1,
                    "box-originated 0x5204 consumed locally");

        ASSERT_TRUE(g_last_proxy_usb_len == 0,
                    "undeclared 0x520x MUST NEVER leak onto stock Volvo S90 USB ADCL_iAP2!");
        ASSERT_TRUE(g_udp_packets_sent == 3 && g_last_udp_port == 55204U && g_last_udp_len == 168U,
                    "168-byte S90TBT1 UDP datagrams pushed to vehicle port 55204");
        uint32_t tbt_magic = (uint32_t)g_last_udp_pkt[0] | ((uint32_t)g_last_udp_pkt[1] << 8) |
                             ((uint32_t)g_last_udp_pkt[2] << 16) | ((uint32_t)g_last_udp_pkt[3] << 24);
        ASSERT_TRUE(tbt_magic == 0x31544254U && g_last_udp_pkt[0x0C] == 1U && g_last_udp_pkt[0x0D] == 3U &&
                    g_last_udp_pkt[0x23] == 2U && g_last_udp_pkt[0x25] == 2U && g_last_udp_pkt[0x2D] == 0x04U,
                    "S90TBT1 carries exact route_state=1, TurnRight=3, 2 lanes, lane[1] Preferred+RightArrow");
        ASSERT_TRUE((g_hid_zoom_in_presses - base_in_before) == 3,
                    "approaching turn at 180m (<=280m) stepped Dynamic Breathing Zoom In to +3 close-up");

        /* Now simulate entering a 2400m highway stretch (lanes_showing=0, maneuver_state=0) -> steps AC Zoom Out (0x02)! */
        uint8_t tbt_5201_highway[] = {
            0x40, 0x40, 0x00, 24, 0x52, 0x01,
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x05, 0x00, 0x02, 0x00,
            0x00, 0x05, 0x00, 0x12, 0x00,                   /* pid=18: lanes_showing=0 */
            0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x09, 0x60  /* pid=6: 2400m >= 1800m */
        };
        tbt_5201_highway[3] = (uint8_t)sizeof(tbt_5201_highway);
        ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(
                        iphone_link, tbt_5201_highway, sizeof(tbt_5201_highway), 3) == 1,
                    "highway 2400m 0x5201 processed");
        ASSERT_TRUE(g_hid_zoom_out_presses == base_out_before + 1,
                    "2400m highway stretch triggered virtual Cluster HID AC Zoom Out (0x022E)");

        /* Simulate mid-stream navigation app switch ("Apple Maps" -> "Gaode") -> re-anchors Zoom In! */
        int in_before_switch = g_hid_zoom_in_presses;
        uint8_t tbt_5201_app_switch[] = {
            0x40, 0x40, 0x00, 29, 0x52, 0x01,
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x08, 0x00, 0x06, 0x00, 0x00, 0x02, 0x58, /* 600m urban approach -> target +2 */
            0x00, 0x0A, 0x00, 0x0F, 'G','a','o','d','e', 0x00
        };
        tbt_5201_app_switch[3] = (uint8_t)sizeof(tbt_5201_app_switch);
        ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(
                        iphone_link, tbt_5201_app_switch, sizeof(tbt_5201_app_switch), 3) == 1,
                    "app switch 0x5201 processed");
        ASSERT_TRUE(g_hid_zoom_in_presses == in_before_switch + 1,
                    "mid-stream map app switch must re-anchor and dispatch fresh AC Zoom In");

        uint8_t r7_done = 0;
        ASSERT_TRUE(AirPlayReceiverSessionTearDown(fake_session, NULL, 0, &r7_done) == 0, "Run 7 TEARDOWN");
        mock_CFRelease(resp);
        mock_CFRelease(req);
        close(iphone_fd);
        close(car_conn_fd);
        close(car_srv_fd);
        ASSERT_TRUE(count_open_vfds() == 0, "zero leaked VFDs after Run 7 UDP + Dynamic Zoom test");

        /* 5d. Two-Tier 0x1D03 (IdentificationRejected) Instant Same-Link Rollback Shield */
        ASSERT_TRUE(iAP2LinkQueueSendData(iphone_link, stripped_1d01, 18, 3, NULL, NULL) == 1U, "tier 0 0x1D01");
        uint32_t tier0_len = g_last_sent_iap2_len;
        uint8_t pkt_1d03[6] = {0x40, 0x40, 0x00, 0x06, 0x1D, 0x03};
        g_last_sent_iap2_len = 0;
        ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(iphone_link, pkt_1d03, 6, 3) == 1,
                    "1st 0x1D03 intercepted (absorbed from libiAP2Link)");
        ASSERT_TRUE(g_last_sent_iap2_len > 18 && g_last_sent_iap2_len < tier0_len,
                    "1st 0x1D03 must immediately resend Tier 1 minimal mandatory-only 0x001E");
        g_last_sent_iap2_len = 0;
        ASSERT_TRUE(_Z23iAP2LinkDataReadyCommonP11iAP2Link_stPhjh(iphone_link, pkt_1d03, 6, 3) == 1,
                    "2nd 0x1D03 intercepted (absorbed from libiAP2Link)");
        ASSERT_TRUE(g_last_sent_iap2_len == 18 && memcmp(g_last_sent_iap2, stripped_1d01, 18) == 0,
                    "2nd 0x1D03 must immediately resend 100% unmodified 18B stock 0x1D01 on same link");
    }

    if (g_car_setup_resp_holder) mock_CFRelease(g_car_setup_resp_holder);
    mock_CFRelease(d0); mock_CFRelease(d1); mock_CFRelease(car_disps); mock_CFRelease(car_ext); mock_CFRelease(car_info);
    mock_CFRelease(k_uuid); mock_CFRelease(k_w); mock_CFRelease(k_h);
    mock_CFRelease(k_disps); mock_CFRelease(k_modes); mock_CFRelease(k_ext);
    mock_CFRelease(k_streams); mock_CFRelease(k_type); mock_CFRelease(k_cid); mock_CFRelease(k_dp);
    mock_CFRelease(k_sid); mock_CFRelease(k_en_feat);

    printf("HOST_C_BRIDGE_TEST_PASS: 12 SETUP/TEARDOWN(111) cycles + 9 hooks + enabledFeatures + watchdog + 0 FD leaks\n");
    return 0;
}
