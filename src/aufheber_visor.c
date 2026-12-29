/* aufheber_visor.c — AUFHEBER-VISOR v4.1.0 Core Implementation
 * Pure ISO C11 + POSIX mmap/pthread/clock, zero OpenSSL, zero Python, zero Go runtime.
 */
#define _GNU_SOURCE
#include "aufheber_visor.h"
#include "crypto_ed25519.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_pkey_mprotect
#define SYS_pkey_mprotect 329
#endif
#ifndef SYS_pkey_alloc
#define SYS_pkey_alloc 330
#endif
#ifndef SYS_pkey_free
#define SYS_pkey_free 331
#endif
#ifndef SEGV_PKUERR
#define SEGV_PKUERR 4
#endif

typedef int64_t (*AvStellaKernelFn)(SolV5CapEnv *env, int64_t fuel_budget);

static bool av_has_ospke_cached(void);

static inline uint32_t av_pkru_read(void) {
#if defined(__x86_64__)
    uint32_t pkru = 0u, edx_zero = 0u;
    __asm__ __volatile__(
        "xor %%ecx, %%ecx\n\t"
        "rdpkru\n\t"
        : "=a"(pkru), "=d"(edx_zero)
        :
        : "rcx", "memory"
    );
    (void)edx_zero;
    return pkru;
#else
    return 0u;
#endif
}

static inline void av_pkru_write(uint32_t pkru) {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "xor %%ecx, %%ecx\n\t"
        "xor %%edx, %%edx\n\t"
        "wrpkru\n\t"
        "lfence\n\t"
        :
        : "a"(pkru)
        : "rcx", "rdx", "memory"
    );
#else
    (void)pkru;
#endif
}

static inline bool av_pkru_enter_tenant_voucher(const AvVisor *v, uint8_t tenant_id,
                                                uint32_t *out_saved) {
    if (!v || !v->hw_iso.hw_pku_available || tenant_id >= AV_MAX_TENANTS) return false;
    int32_t pkey = v->tenants[av_nospec_index(tenant_id, AV_MAX_TENANTS)].pku_key;
    if (pkey < 1 || pkey > 15 || !av_has_ospke_cached()) return false;
    uint32_t saved = av_pkru_read();
    uint32_t next = saved & ~(3u << (2u * (uint32_t)pkey));
    if (next == saved) return false;
    *out_saved = saved;
    av_pkru_write(next);
    return true;
}

static inline bool av_pkru_enter_guest_codelet(const AvVisor *v, uint8_t tenant_id,
                                               uint32_t *out_saved) {
    if (!v || !v->hw_iso.hw_pku_available || tenant_id >= AV_MAX_TENANTS) return false;
    uint32_t active_mask = atomic_load_explicit(&v->pku_active_keys_mask, memory_order_acquire);
    uint32_t other_keys = active_mask & ~1u; /* Preserve pkey 0 (host stack/env/code) */
    int32_t own_pkey = v->tenants[av_nospec_index(tenant_id, AV_MAX_TENANTS)].pku_key;
    if (own_pkey >= 1 && own_pkey <= 15) {
        other_keys &= ~(1u << (uint32_t)own_pkey);
    }
    if (other_keys == 0u && (own_pkey < 1 || own_pkey > 15)) return false;
    if (!av_has_ospke_cached()) return false;

    uint32_t saved = av_pkru_read();
    uint32_t next = saved;
    if (own_pkey >= 1 && own_pkey <= 15) {
        next &= ~(3u << (2u * (uint32_t)own_pkey));
    }
    for (uint32_t k = 1u; k <= 15u; k++) {
        if ((other_keys >> k) & 1u) {
            next |= (3u << (2u * k));
        }
    }
    if (next == saved) return false;
    *out_saved = saved;
    av_pkru_write(next);
    return true;
}

static inline void av_pkru_exit(bool switched, uint32_t saved) {
    if (switched) av_pkru_write(saved);
}

/* Raw Stella-verified x86-64 codelets are page-aligned mmap RX blobs and do not
 * carry Clang's -fsanitize=function -8(%rip) RTTI type header before entry. */
#if defined(__clang__)
__attribute__((no_sanitize("function")))
#endif
static inline int64_t av_invoke_stella_codelet(const AvVisor *v,
                                               uint8_t caller_tenant,
                                               AvStellaKernelFn fn,
                                               SolV5CapEnv *env,
                                               int64_t fuel_budget) {
    uint32_t saved_pkru = 0u;
    bool switched = av_pkru_enter_guest_codelet(v, caller_tenant, &saved_pkru);
    int64_t r = fn(env, fuel_budget);
    av_pkru_exit(switched, saved_pkru);
    return r;
}

/* SEC-44: Track sealed RX VMAs intentionally retained when mseal(2) blocks munmap (-EPERM) */
static inline void av_release_sealed_code(AvVisor *v, AlkahestSealedCode *sc) {
    if (!sc) return;
    int rc = alkahest_seal_release(sc);
    if (v && rc == -EPERM) {
        atomic_fetch_add_explicit(&v->mseal_vmas_retained, 1ULL, memory_order_relaxed);
    }
}

/* Atomic rw_state bit definitions for AvCapSlot */
#define AV_RW_WRITER_BIT   (1ULL << 63)
#define AV_RW_READER_MASK  0x00000000FFFFFFFFULL
#define AV_RW_EPOCH_SHIFT  32u
#define AV_RW_EPOCH_MASK   0x7FFFFFFF00000000ULL

/* Atomic AvVoucher.meta bit packing */
#define AV_VMETA_ACTIVE      (1ULL << 0)
#define AV_VMETA_KERNEL_ONLY (1ULL << 1)
#define AV_VMETA_DRAINING    (1ULL << 2)

static inline uint64_t av_vmeta_pack_ex(bool active, bool kernel_only, bool draining,
                                        uint8_t tid, uint16_t gen) {
    return (active ? AV_VMETA_ACTIVE : 0ULL) |
           (kernel_only ? AV_VMETA_KERNEL_ONLY : 0ULL) |
           (draining ? AV_VMETA_DRAINING : 0ULL) |
           ((uint64_t)tid << 8) |
           ((uint64_t)gen << 16);
}
static inline uint64_t av_vmeta_pack(bool active, bool kernel_only, uint8_t tid, uint16_t gen) {
    return av_vmeta_pack_ex(active, kernel_only, false, tid, gen);
}
static inline bool     av_vmeta_active(uint64_t m)      { return (m & AV_VMETA_ACTIVE) != 0ULL; }
static inline bool     av_vmeta_kernel_only(uint64_t m) { return (m & AV_VMETA_KERNEL_ONLY) != 0ULL; }
static inline bool     av_vmeta_draining(uint64_t m)    { return (m & AV_VMETA_DRAINING) != 0ULL; }
static inline uint8_t  av_vmeta_tenant(uint64_t m)      { return (uint8_t)((m >> 8) & 0xFFu); }
static inline uint16_t av_vmeta_gen(uint64_t m)         { return (uint16_t)((m >> 16) & 0xFFFFu); }

static inline void av_cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#else
    sched_yield();
#endif
}

static inline void av_spin_lock(_Atomic uint32_t *lk) {
    uint32_t spins = 0u;
    while (atomic_exchange_explicit(lk, 1u, memory_order_acquire) != 0u) {
        while (atomic_load_explicit(lk, memory_order_relaxed) != 0u) {
            av_cpu_relax();
            if ((++spins & 0x3FFu) == 0u) sched_yield();
        }
    }
}

static inline void av_spin_unlock(_Atomic uint32_t *lk) {
    atomic_store_explicit(lk, 0u, memory_order_release);
}

static inline uint64_t av_rdtscp_cycles(void) {
#if defined(__x86_64__) || defined(__i386__)
    uint32_t lo = 0, hi = 0, aux = 0;
    __asm__ __volatile__("rdtscp\n\tlfence" : "=a"(lo), "=d"(hi), "=c"(aux) :: "memory");
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#else
    return av_now_ns();
#endif
}

static inline uint64_t av_fnv1a_64(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* Volatile-barrier secret wiping (cannot be eliminated by compiler DSE) */
static void av_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

/* Constant-time byte comparison (blocks timing side-channels on digests/keys) */
__attribute__((noinline))
static bool av_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint32_t diff = 0u;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
        __asm__ __volatile__("" : "+r"(diff));
    }
    uint32_t eq = (uint32_t)((diff - 1u) >> 31);
    __asm__ __volatile__("" : "+r"(eq));
    return eq != 0u;
}

/* Deliberately leaky byte comparison used ONLY as Dudect positive calibration control */
__attribute__((noinline))
static bool av_leaky_early_cmp_control(const uint8_t *a, const uint8_t *b, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

static void av_put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void av_put_le64(uint8_t *dst, uint64_t v) {
    for (unsigned i = 0; i < 8u; i++) {
        dst[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

/* Fail-closed OS CSPRNG via Linux getrandom(2) with /dev/urandom fallback */
static int av_os_random_bytes(uint8_t *buf, size_t len) {
#ifdef SYS_getrandom
    size_t got = 0;
    while (got < len) {
        long r = syscall(SYS_getrandom, buf + got, len - got, 0);
        if (r > 0) { got += (size_t)r; continue; }
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    if (got == len) return 0;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, buf + off, len - off);
        if (r > 0) { off += (size_t)r; continue; }
        if (r < 0 && errno == EINTR) continue;
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static inline void av_cpuid(uint32_t leaf, uint32_t subleaf,
                            uint32_t *eax, uint32_t *ebx,
                            uint32_t *ecx, uint32_t *edx) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__(
        "cpuid"
        : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
        : "a"(leaf), "c"(subleaf)
    );
#else
    (void)leaf; (void)subleaf;
    *eax = *ebx = *ecx = *edx = 0u;
#endif
}

static bool av_has_ospke_cached(void) {
    static _Atomic int g_ospke_state = 0; /* 0=unprobed, 1=no, 2=yes */
    int s = atomic_load_explicit(&g_ospke_state, memory_order_acquire);
    if (s != 0) return (s == 2);
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    av_cpuid(0u, 0u, &eax, &ebx, &ecx, &edx);
    bool ok = false;
    if (eax >= 7u) {
        av_cpuid(7u, 0u, &eax, &ebx, &ecx, &edx);
        bool pku = ((ecx >> 3) & 1u) != 0u;
        bool ospke = ((ecx >> 4) & 1u) != 0u;
        ok = (pku && ospke);
    }
    atomic_store_explicit(&g_ospke_state, ok ? 2 : 1, memory_order_release);
    return ok;
}

/* =========================================================================
 * Multi-Tier Hardware Isolation Probe, TIER2 MMU Self-Test & Audited WRPKRU
 * ========================================================================= */
AV_API AvHwIsoProbe av_probe_hw_isolation(void) {
    AvHwIsoProbe p;
    memset(&p, 0, sizeof(p));

    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    av_cpuid(0u, 0u, &eax, &ebx, &ecx, &edx);
    uint32_t max_leaf = eax;
    if (max_leaf >= 7u) {
        av_cpuid(7u, 0u, &eax, &ebx, &ecx, &edx);
        p.cpuid_avx2   = ((ebx >> 5) & 1u) != 0u;
        p.cpuid_sha_ni = ((ebx >> 29) & 1u) != 0u;
        p.cpuid_pku    = ((ecx >> 3) & 1u) != 0u;
        p.cpuid_ospke  = ((ecx >> 4) & 1u) != 0u;
    }
    av_cpuid(0x80000000u, 0u, &eax, &ebx, &ecx, &edx);
    if (eax >= 0x80000001u) {
        av_cpuid(0x80000001u, 0u, &eax, &ebx, &ecx, &edx);
        p.cpuid_rdtscp = ((edx >> 27) & 1u) != 0u;
    }

    errno = 0;
    long pk = syscall(SYS_pkey_alloc, 0UL, 0UL);
    if (pk >= 0) {
        p.pkey_alloc_ok = true;
        syscall(SYS_pkey_free, (unsigned long)pk);
    } else {
        p.pkey_alloc_ok = false;
        p.probe_errno = errno;
    }

    p.hw_pku_available = (p.cpuid_pku && p.cpuid_ospke && p.pkey_alloc_ok);
    if (p.hw_pku_available) {
        p.highest_active_tier = AV_ISO_TIER3_HW_PKU_WRPKRU;
        snprintf(p.status_tag, sizeof(p.status_tag), "TIER3_HW_PKU_WRPKRU_ACTIVE");
    } else if (!p.cpuid_ospke) {
        p.highest_active_tier = AV_ISO_TIER2_MMU_MPROTECT;
        snprintf(p.status_tag, sizeof(p.status_tag), "TIER2_MMU_SPECTRE_ACTIVE_NO_HW_PKU");
    } else {
        p.highest_active_tier = AV_ISO_TIER2_MMU_MPROTECT;
        snprintf(p.status_tag, sizeof(p.status_tag), "TIER2_MMU_PKEY_ALLOC_ERR_%d", p.probe_errno);
    }
    return p;
}

/* Audited hardware PKU WRPKRU trampoline (emits rdpkru / wrpkru / lfence).
 * SEC-32: Checks cached CPUID PKU+OSPKE before executing RDPKRU/WRPKRU so calling on
 * non-PKU CPUs fails closed (returns 0 without calling fn) instead of raising SIGILL.
 * Restores saved_pkru when host_pkru_restore == AV_PKRU_RESTORE_SAVED.
 */
AV_API __attribute__((noinline))
uint64_t av_pku_wrpkru_gate(uint64_t (*fn)(uint64_t), uint64_t arg,
                            uint32_t tenant_pkru_mask, uint32_t host_pkru_restore) {
    if (!fn) return 0ULL;
#if defined(__x86_64__)
    if (!av_has_ospke_cached()) {
        return 0ULL;
    }
    uint32_t saved_pkru = 0u;
    uint32_t edx_zero = 0u;
    __asm__ __volatile__(
        "xor %%ecx, %%ecx\n\t"
        "rdpkru\n\t"
        : "=a"(saved_pkru), "=d"(edx_zero)
        :
        : "rcx", "memory"
    );
    (void)edx_zero;
    uint32_t restore_val = (host_pkru_restore == AV_PKRU_RESTORE_SAVED)
                               ? saved_pkru
                               : host_pkru_restore;
    __asm__ __volatile__(
        "xor %%ecx, %%ecx\n\t"
        "xor %%edx, %%edx\n\t"
        "wrpkru\n\t"
        "lfence\n\t"
        :
        : "a"(tenant_pkru_mask)
        : "rcx", "rdx", "memory"
    );
    uint64_t res = fn(arg);
    __asm__ __volatile__(
        "xor %%ecx, %%ecx\n\t"
        "xor %%edx, %%edx\n\t"
        "wrpkru\n\t"
        "lfence\n\t"
        :
        : "a"(restore_val)
        : "rcx", "rdx", "memory"
    );
    return res;
#else
    (void)tenant_pkru_mask;
    (void)host_pkru_restore;
    return 0ULL;
#endif
}

/* SEC-31: Thread-safe TIER2 live hardware MMU SIGSEGV enforcement verification.
 * Runs the mprotect(PROT_NONE) probe inside a short-lived forked child process so
 * parent process-wide SIGSEGV handlers and multi-threaded workers are never disturbed.
 */
AV_API bool av_verify_tier2_mmu_fault(AvVisor *v, uint8_t tenant_id) {
    if (!v || tenant_id >= AV_MAX_TENANTS) return false;
    uint32_t tidx = av_nospec_index(tenant_id, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return false;

    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        long ps_l = sysconf(_SC_PAGESIZE);
        size_t ps = (ps_l > 0) ? (size_t)ps_l : 4096u;
        void *page = mmap(NULL, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) _exit(10);
        volatile uint8_t *p = (volatile uint8_t *)page;
        p[0] = 0xA5u;
        if (mprotect(page, ps, PROT_NONE) != 0) _exit(11);
        /* Reset SIGSEGV to SIG_DFL inside child so hardware MMU trap terminates with SIGSEGV */
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGSEGV, &sa, NULL);
        volatile uint8_t probe = p[0];
        (void)probe;
        _exit(12); /* Failed to trap */
    }

    int st = 0;
    pid_t wr;
    do { wr = waitpid(pid, &st, 0); } while (wr < 0 && errno == EINTR);
    return (wr == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
}

static void av_tier3_pku_sigsegv_handler(int sig, siginfo_t *si, void *uc) {
    (void)sig; (void)uc;
    if (si && si->si_code == SEGV_PKUERR) {
        _exit(77);
    }
    _exit(78);
}

/* SEC-38: Forked-child live hardware PKU (SEGV_PKUERR) enforcement self-test.
 * Returns true iff CPU+OS support PKU, both tenants hold distinct hardware pkeys,
 * and a guest operating under tenant_a's PKRU mask triggers hardware SEGV_PKUERR
 * when attempting to read a page tagged with tenant_b's pkey. Fails closed (false)
 * without SIGILL on non-PKU hosts.
 */
AV_API bool av_verify_tier3_pku_fault(AvVisor *v, uint8_t tenant_a, uint8_t tenant_b) {
    if (!v || !v->hw_iso.hw_pku_available || !av_has_ospke_cached()) return false;
    if (tenant_a >= AV_MAX_TENANTS || tenant_b >= AV_MAX_TENANTS || tenant_a == tenant_b) return false;
    uint32_t ta_idx = av_nospec_index(tenant_a, AV_MAX_TENANTS);
    uint32_t tb_idx = av_nospec_index(tenant_b, AV_MAX_TENANTS);
    if (!v->tenants[ta_idx].active || !v->tenants[tb_idx].active) return false;
    int32_t pk_b = v->tenants[tb_idx].pku_key;
    if (pk_b < 1 || pk_b > 15 || pk_b == v->tenants[ta_idx].pku_key) return false;

    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        long ps_l = sysconf(_SC_PAGESIZE);
        size_t ps = (ps_l > 0) ? (size_t)ps_l : 4096u;
        void *page = mmap(NULL, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) _exit(10);
        volatile uint8_t *p = (volatile uint8_t *)page;
        p[0] = 0x5Au;
        if (syscall(SYS_pkey_mprotect, page, ps, PROT_READ | PROT_WRITE, (long)pk_b) != 0) {
            _exit(11);
        }
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = av_tier3_pku_sigsegv_handler;
        sa.sa_flags = SA_SIGINFO;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGSEGV, &sa, NULL);

        uint32_t saved_pkru = 0u;
        (void)av_pkru_enter_guest_codelet(v, tenant_a, &saved_pkru);
        volatile uint8_t probe = p[0];
        (void)probe;
        _exit(12); /* Failed to trap under PKU */
    }

    int st = 0;
    pid_t wr;
    do { wr = waitpid(pid, &st, 0); } while (wr < 0 && errno == EINTR);
    return (wr == pid && WIFEXITED(st) && WEXITSTATUS(st) == 77);
}

/* =========================================================================
 * Tamper-Evident SHA-256 Cryptographic Audit Hash Chain
 * ========================================================================= */
static void av_audit_hash_step(const uint8_t prev_hash[32], const AvAuditEvent *ev,
                               uint8_t out_hash[32]) {
    static const char TAG[18] = "AUFHEBER-V4-AUDIT";
    uint8_t buf[18u + 32u + 8u + 4u + 1u + 4u + 32u];
    size_t pos = 0;
    memcpy(buf + pos, TAG, sizeof(TAG)); pos += sizeof(TAG);
    memcpy(buf + pos, prev_hash, 32u); pos += 32u;
    av_put_le64(buf + pos, ev->seq); pos += 8u;
    av_put_le32(buf + pos, ev->kind); pos += 4u;
    buf[pos++] = ev->tenant_id;
    av_put_le32(buf + pos, ev->target_id); pos += 4u;
    memcpy(buf + pos, ev->detail_sha256, 32u); pos += 32u;
    ns_sha256(buf, pos, out_hash);
}

/* Caller MUST hold v->ctrl_lock (SEC-27) */
static void av_audit_append_locked(AvVisor *v, AvAuditEventKind kind, uint8_t tenant_id,
                                   uint32_t target_id, const uint8_t detail_sha256[32]) {
    if (!v) return;
    v->audit_total_events++;
    if (v->audit_count >= AV_AUDIT_LOG_CAP) {
        atomic_fetch_add_explicit(&v->audit_dropped, 1ULL, memory_order_relaxed);
        return;
    }
    AvAuditEvent *ev = &v->audit_log[v->audit_count];
    ev->seq = (uint64_t)v->audit_count + 1ULL;
    ev->kind = (uint32_t)kind;
    ev->tenant_id = tenant_id;
    ev->target_id = target_id;
    if (detail_sha256) {
        memcpy(ev->detail_sha256, detail_sha256, 32u);
    } else {
        memset(ev->detail_sha256, 0, 32u);
    }
    av_audit_hash_step(v->audit_head_sha256, ev, ev->chain_sha256);
    memcpy(v->audit_head_sha256, ev->chain_sha256, 32u);
    v->audit_count++;
}

AV_API AvStatus av_audit_chain_verify(const AvVisor *v, uint32_t *out_events,
                                      uint8_t out_head[32]) {
    if (!v || !v->ctrl_lock_inited) return AV_ERR_INVALID_ARG;
    pthread_mutex_t *lk = (pthread_mutex_t *)&v->ctrl_lock;
    pthread_mutex_lock(lk);
    if (v->audit_count > AV_AUDIT_LOG_CAP) {
        pthread_mutex_unlock(lk);
        return AV_ERR_INVALID_ARG;
    }
    uint8_t running[32];
    memset(running, 0, sizeof(running));
    for (uint32_t i = 0; i < v->audit_count; i++) {
        const AvAuditEvent *ev = &v->audit_log[i];
        if (ev->seq != (uint64_t)i + 1ULL) {
            pthread_mutex_unlock(lk);
            return AV_ERR_AUDIT_TAMPERED;
        }
        uint8_t expected[32];
        av_audit_hash_step(running, ev, expected);
        if (!av_ct_eq(expected, ev->chain_sha256, 32u)) {
            pthread_mutex_unlock(lk);
            return AV_ERR_AUDIT_TAMPERED;
        }
        memcpy(running, expected, 32u);
    }
    if (!av_ct_eq(running, v->audit_head_sha256, 32u)) {
        pthread_mutex_unlock(lk);
        return AV_ERR_AUDIT_TAMPERED;
    }
    uint32_t ev_count = v->audit_count;
    pthread_mutex_unlock(lk);
    if (out_events) *out_events = ev_count;
    if (out_head) memcpy(out_head, running, 32u);
    return AV_OK;
}

/* =========================================================================
 * Version & Clocks
 * ========================================================================= */
AV_API uint32_t av_visor_abi_version(void) {
    return (AV_VERSION_MAJOR << 16) | (AV_VERSION_MINOR << 8) | AV_VERSION_PATCH;
}

AV_API uint64_t av_now_ns(void) {
    struct timespec ts;
#ifdef CLOCK_MONOTONIC_RAW
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static size_t av_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    return (ps > 0) ? (size_t)ps : 4096u;
}

/* =========================================================================
 * Atomic Slot Locking (Quiescent Drain for DAD Swaps & Stateful Caps)
 * Lock Hierarchy: ctrl_lock -> slot_lock_exclusive (NEVER reverse)
 * ========================================================================= */
static void av_slot_lock_exclusive(AvCapSlot *slot) {
    uint32_t spins = 0;
    for (;;) {
        uint64_t s = atomic_load_explicit(&slot->rw_state, memory_order_relaxed);
        if ((s & AV_RW_WRITER_BIT) != 0ULL) {
            av_cpu_relax();
            if ((++spins & 0x3FFu) == 0u) sched_yield();
            continue;
        }
        if (atomic_compare_exchange_weak_explicit(
                &slot->rw_state, &s, s | AV_RW_WRITER_BIT,
                memory_order_acquire, memory_order_relaxed)) {
            break;
        }
    }
    spins = 0;
    while ((atomic_load_explicit(&slot->rw_state, memory_order_acquire) & AV_RW_READER_MASK) != 0ULL) {
        av_cpu_relax();
        if ((++spins & 0x3FFu) == 0u) sched_yield();
    }
}

static void av_slot_unlock_exclusive(AvCapSlot *slot, bool bump_epoch) {
    uint64_t s = atomic_load_explicit(&slot->rw_state, memory_order_relaxed);
    uint64_t epoch = (s & AV_RW_EPOCH_MASK) >> AV_RW_EPOCH_SHIFT;
    if (bump_epoch) {
        epoch = (epoch + 1ULL) & 0x7FFFFFFFULL;
    }
    uint64_t next = (epoch << AV_RW_EPOCH_SHIFT);
    atomic_store_explicit(&slot->rw_state, next, memory_order_release);
}

static void av_slot_lock_shared(AvCapSlot *slot) {
    uint32_t spins = 0;
    for (;;) {
        uint64_t s = atomic_load_explicit(&slot->rw_state, memory_order_relaxed);
        if ((s & AV_RW_WRITER_BIT) != 0ULL || (s & AV_RW_READER_MASK) >= 0xFFFFFFFEULL) {
            av_cpu_relax();
            if ((++spins & 0x3FFu) == 0u) sched_yield();
            continue;
        }
        if (atomic_compare_exchange_weak_explicit(
                &slot->rw_state, &s, s + 1ULL,
                memory_order_acquire, memory_order_relaxed)) {
            return;
        }
    }
}

static void av_slot_unlock_shared(AvCapSlot *slot) {
    atomic_fetch_sub_explicit(&slot->rw_state, 1ULL, memory_order_release);
}

/* SEC-47: Saturating atomic u32 increment (prevents UINT32_MAX -> 0 wraparound) */
static inline uint32_t av_atomic_sat_inc_u32(_Atomic uint32_t *p) {
    uint32_t cur = atomic_load_explicit(p, memory_order_relaxed);
    for (;;) {
        if (cur == UINT32_MAX) return UINT32_MAX;
        if (atomic_compare_exchange_weak_explicit(
                p, &cur, cur + 1u, memory_order_acq_rel, memory_order_relaxed)) {
            return cur + 1u;
        }
    }
}

/* Tier-0 Atomic Non-Oracle Fault Accounting.
 * INVARIANT: Caller MUST NOT hold v->ctrl_lock or any AvCapSlot lock!
 */
static void av_fuse_record_fault(AvVisor *v, uint8_t tid, int kind) {
    if (!v || tid >= AV_MAX_TENANTS) return;
    uint32_t idx = av_nospec_index(tid, AV_MAX_TENANTS);
    if (!v->tenants[idx].active) return;
    AvTenant *t = &v->tenants[idx];
    atomic_fetch_add_explicit(&v->total_security_blocks, 1ULL, memory_order_relaxed);
    uint32_t faults = av_atomic_sat_inc_u32(&t->fuse.fault_count);
    if (kind == 1) (void)av_atomic_sat_inc_u32(&t->fuse.syscall_escape_blocks);
    else if (kind == 2) (void)av_atomic_sat_inc_u32(&t->fuse.oob_blocks);
    else if (kind == 3) (void)av_atomic_sat_inc_u32(&t->fuse.stale_gen_blocks);
    else if (kind == 4) (void)av_atomic_sat_inc_u32(&t->fuse.cross_tenant_blocks);
    else if (kind == 5) (void)av_atomic_sat_inc_u32(&t->fuse.fuel_traps);

    if (t->fuse.b_max_faults > 0 && faults >= t->fuse.b_max_faults &&
        !atomic_load_explicit(&t->fuse.tripped, memory_order_acquire)) {
        (void)av_tenant_quarantine(v, tid);
    }
}

/* =========================================================================
 * SEC-24 & SEC-37: Contract & SolV5CapEnv Runtime Capacity Binding Validation
 * ========================================================================= */
static AvStatus av_validate_contract_only(const StellaV5Contract *ct) {
    if (!ct) return AV_ERR_INVALID_ARG;
    if (ct->decode_only_mode != 0u) return AV_ERR_INVALID_ARG;
    if (ct->n_slices > V5_MAX_SLICES || ct->n_dicts > V5_MAX_DICTS) return AV_ERR_CONTRACT_MISMATCH;
    for (uint32_t i = 0; i < ct->n_slices; i++) {
        uint8_t esz = ct->slice_elem_size[i];
        if (esz != 1u && esz != 2u && esz != 4u && esz != 8u) return AV_ERR_CONTRACT_MISMATCH;
        if (ct->slice_cap_bytes[i] < 0) return AV_ERR_CONTRACT_MISMATCH;
        if (((uint64_t)ct->slice_cap_bytes[i] % (uint64_t)esz) != 0ULL) return AV_ERR_CONTRACT_MISMATCH;
    }
    for (uint32_t d = 0; d < ct->n_dicts; d++) {
        if (ct->dict_slot_cap[d] > UINT64_MAX / sizeof(int32_t)) return AV_ERR_OVERFLOW;
    }
    return AV_OK;
}

static AvStatus av_validate_contract_and_env(const StellaV5Contract *ct, const SolV5CapEnv *env) {
    AvStatus st = av_validate_contract_only(ct);
    if (st != AV_OK) return st;
    if (!env) {
        /* If contract declares any slices or dicts, a non-NULL env is required when executing */
        return (ct->n_slices == 0u && ct->n_dicts == 0u) ? AV_OK : AV_ERR_CONTRACT_MISMATCH;
    }
    for (uint32_t i = 0; i < ct->n_slices; i++) {
        const SolV5Slice *sl = &env->slices[i];
        uint64_t esz = (uint64_t)ct->slice_elem_size[i];
        uint64_t req_bytes = (uint64_t)ct->slice_cap_bytes[i];
        if (sl->len < 0 || sl->cap < 0 || sl->len > sl->cap) return AV_ERR_CONTRACT_MISMATCH;
        if ((uint64_t)sl->cap > UINT64_MAX / esz) return AV_ERR_OVERFLOW;
        uint64_t actual_cap_bytes = (uint64_t)sl->cap * esz;
        if (actual_cap_bytes < req_bytes) return AV_ERR_CONTRACT_MISMATCH;
        if ((req_bytes > 0ULL || sl->len > 0) && sl->data == NULL) return AV_ERR_CONTRACT_MISMATCH;
    }
    for (uint32_t d = 0; d < ct->n_dicts; d++) {
        const SolV5Dict *dk = &env->dicts[d];
        if (dk->entry_cap < 0 || dk->entry_len < 0 || dk->live_count < 0) return AV_ERR_CONTRACT_MISMATCH;
        if (dk->entry_len > dk->entry_cap || dk->live_count > dk->entry_len) return AV_ERR_CONTRACT_MISMATCH;
        if ((uint64_t)dk->entry_cap > UINT64_MAX / sizeof(SolV5DictEntry)) return AV_ERR_OVERFLOW;
        if (dk->entry_cap > 0 && dk->entries == NULL) return AV_ERR_CONTRACT_MISMATCH;
        if (dk->slots == NULL) return AV_ERR_CONTRACT_MISMATCH;
        /* SEC-37: Reject UINT64_MAX wraparound and bind (slot_mask + 1) <= slot_cap */
        if (dk->slot_mask == UINT64_MAX) return AV_ERR_CONTRACT_MISMATCH;
        if (dk->slot_cap <= 0) return AV_ERR_CONTRACT_MISMATCH;
        if ((uint64_t)dk->slot_cap > UINT64_MAX / sizeof(int32_t)) return AV_ERR_OVERFLOW;
        if ((uint64_t)dk->slot_cap < ct->dict_slot_cap[d]) return AV_ERR_CONTRACT_MISMATCH;
        /* slot_mask must be (2^k - 1) and (slot_mask + 1) must fit within backing slot_cap */
        if (((dk->slot_mask + 1ULL) & dk->slot_mask) != 0ULL) return AV_ERR_CONTRACT_MISMATCH;
        if ((dk->slot_mask + 1ULL) > (uint64_t)dk->slot_cap) return AV_ERR_CONTRACT_MISMATCH;
    }
    return AV_OK;
}

/* =========================================================================
 * Lifecycle
 * ========================================================================= */
AV_API AvStatus av_visor_init(AvVisor *v, bool strict_baremetal) {
    if (!v) return AV_ERR_INVALID_ARG;
    memset(v, 0, sizeof(*v));
    if (pthread_mutex_init(&v->ctrl_lock, NULL) != 0) {
        return AV_ERR_ALLOC;
    }
    v->ctrl_lock_inited = true;

    for (uint32_t i = 0; i < AV_RECEIPT_BUCKETS; i++) {
        v->receipt_buckets[i] = -1;
    }
    for (uint32_t i = 0; i < AV_MAX_TENANTS; i++) {
        v->tenants[i].pku_key = -1;
    }
    v->strict_baremetal = strict_baremetal;
    v->posture = alkahest_seal_probe_kernel();
    /* SEC-43: In strict_baremetal mode, activate kernel-enforced PR_SET_MDWE in-process
     * when supported by the running kernel (still permits sealed memfd RX mappings while
     * blocking RWX mmap and RW->RX mprotect W^X transitions process-wide). */
    if (strict_baremetal && v->posture.mdwe_supported) {
        if (alkahest_seal_enable_mdwe() == 0) {
            v->posture.mdwe_enforced_in_process = true;
        }
    }
    v->hw_iso = av_probe_hw_isolation();

    if (ns_crypto_selftest() != 0) {
        v->crypto_selftest_ok = false;
        pthread_mutex_destroy(&v->ctrl_lock);
        v->ctrl_lock_inited = false;
        return AV_ERR_CRYPTO_SELFTEST;
    }
    v->crypto_selftest_ok = true;

    if (av_os_random_bytes(v->ed25519_seed, sizeof(v->ed25519_seed)) != 0) {
        av_secure_zero(v->ed25519_seed, sizeof(v->ed25519_seed));
        pthread_mutex_destroy(&v->ctrl_lock);
        v->ctrl_lock_inited = false;
        return AV_ERR_ENTROPY_FAIL;
    }
    ns_ed25519_publickey(v->ed25519_seed, v->ed25519_pk);
    return AV_OK;
}

AV_API void av_visor_destroy(AvVisor *v) {
    if (!v) return;
    for (uint32_t i = 0; i < AV_MAX_VOUCHERS; i++) {
        uint64_t m = atomic_load_explicit(&v->vouchers[i].meta, memory_order_acquire);
        if ((av_vmeta_active(m) || av_vmeta_draining(m)) && v->vouchers[i].alloc_base) {
            uint8_t v_tid = av_vmeta_tenant(m);
            atomic_store_explicit(&v->vouchers[i].rights, 0ULL, memory_order_release);
            atomic_store_explicit(&v->vouchers[i].meta, 0ULL, memory_order_release);
            while (atomic_load_explicit(&v->vouchers[i].active_ops, memory_order_acquire) != 0u) {
                av_cpu_relax();
            }
            if (v->vouchers[i].payload && v->vouchers[i].payload_len > 0) {
                size_t ps = av_page_size();
                size_t payload_bytes = ((size_t)v->vouchers[i].payload_len + ps - 1u) / ps * ps;
                uint32_t saved_pkru = 0u;
                bool switched = av_pkru_enter_tenant_voucher(v, v_tid, &saved_pkru);
                if (mprotect(v->vouchers[i].payload, payload_bytes, PROT_READ | PROT_WRITE) == 0) {
                    av_secure_zero(v->vouchers[i].payload, v->vouchers[i].payload_len);
                }
                av_pkru_exit(switched, saved_pkru);
                (void)madvise(v->vouchers[i].payload, payload_bytes, MADV_DONTNEED);
            }
            munmap(v->vouchers[i].alloc_base, v->vouchers[i].alloc_len);
            v->vouchers[i].alloc_base = NULL;
            v->vouchers[i].payload = NULL;
        }
    }
    for (uint32_t c = 0; c < AV_MAX_CAPS; c++) {
        for (uint32_t b = 0; b < 2u; b++) {
            if (v->builds[c][b].valid) {
                av_release_sealed_code(v, &v->builds[c][b].sealed);
                v->builds[c][b].valid = false;
            }
        }
    }
    for (uint32_t br = 0; br < AV_MAX_BRIDGES; br++) {
        if (v->bridges[br].valid) {
            av_release_sealed_code(v, &v->bridges[br].sealed);
            v->bridges[br].valid = false;
        }
    }
    /* SEC-38: Release per-tenant hardware PKU protection keys after all vouchers are unmapped */
    for (uint32_t t = 0; t < AV_MAX_TENANTS; t++) {
        if (v->tenants[t].active && v->tenants[t].pku_key >= 1 && v->tenants[t].pku_key <= 15) {
            uint32_t pk = (uint32_t)v->tenants[t].pku_key;
            atomic_fetch_and_explicit(&v->pku_active_keys_mask, ~(1u << pk), memory_order_release);
            (void)syscall(SYS_pkey_free, (unsigned long)pk);
            v->tenants[t].pku_key = -1;
        }
    }
    av_secure_zero(v->ed25519_seed, sizeof(v->ed25519_seed));
    av_secure_zero(v->ed25519_pk, sizeof(v->ed25519_pk));
    if (v->ctrl_lock_inited) {
        pthread_mutex_destroy(&v->ctrl_lock);
        v->ctrl_lock_inited = false;
    }
}

/* =========================================================================
 * Tenant Management & Tier-0 Non-Oracle Circuit Breaker
 * ========================================================================= */
AV_API AvStatus av_tenant_create(AvVisor *v, const char *name, uint64_t rights_mask,
                                 uint32_t fuse_b_max, uint8_t *out_tenant_id) {
    if (!v || !v->ctrl_lock_inited || !name || !out_tenant_id) return AV_ERR_INVALID_ARG;
    pthread_mutex_lock(&v->ctrl_lock);
    for (uint8_t i = 0; i < AV_MAX_TENANTS; i++) {
        if (!v->tenants[i].active) {
            AvTenant *t = &v->tenants[i];
            memset(t, 0, sizeof(*t));
            t->active = true;
            t->tenant_id = i;
            t->pku_key = -1;
            /* SEC-38: Allocate a distinct hardware MPK pkey [1..15] when HW PKU is active */
            if (v->hw_iso.hw_pku_available) {
                long pk = syscall(SYS_pkey_alloc, 0UL, 0UL);
                if (pk >= 1 && pk <= 15) {
                    t->pku_key = (int32_t)pk;
                    atomic_fetch_or_explicit(&v->pku_active_keys_mask,
                                             (1u << (uint32_t)pk),
                                             memory_order_release);
                }
            }
            t->virtual_pid = 1000u + (uint32_t)i;
            atomic_store_explicit(&t->rights_mask, rights_mask, memory_order_release);
            t->fuse.b_max_faults = fuse_b_max;
            atomic_store_explicit(&t->fuse.tripped, false, memory_order_release);
            snprintf(t->name, sizeof(t->name), "%s", name);
            *out_tenant_id = i;
            pthread_mutex_unlock(&v->ctrl_lock);
            return AV_OK;
        }
    }
    pthread_mutex_unlock(&v->ctrl_lock);
    return AV_ERR_CAPACITY;
}

AV_API AvStatus av_tenant_quarantine(AvVisor *v, uint8_t tenant_id) {
    if (!v || !v->ctrl_lock_inited || tenant_id >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(tenant_id, AV_MAX_TENANTS);

    pthread_mutex_lock(&v->ctrl_lock);
    if (!v->tenants[tidx].active) {
        pthread_mutex_unlock(&v->ctrl_lock);
        return AV_ERR_INVALID_ARG;
    }

    AvTenant *t = &v->tenants[tidx];
    bool already = atomic_exchange_explicit(&t->fuse.tripped, true, memory_order_acq_rel);
    atomic_store_explicit(&t->rights_mask, 0ULL, memory_order_release);

    /* Atomically invalidate all tenant vouchers */
    for (uint32_t i = 0; i < AV_MAX_VOUCHERS; i++) {
        uint64_t m = atomic_load_explicit(&v->vouchers[i].meta, memory_order_acquire);
        if (av_vmeta_active(m) && av_vmeta_tenant(m) == tenant_id) {
            uint16_t ng = (uint16_t)(av_vmeta_gen(m) + 1u);
            if (ng == 0u) ng = 1u;
            uint64_t nm = av_vmeta_pack(true, av_vmeta_kernel_only(m), tenant_id, ng);
            atomic_store_explicit(&v->vouchers[i].rights, 0ULL, memory_order_release);
            atomic_store_explicit(&v->vouchers[i].meta, nm, memory_order_release);
        }
    }
    /* SEC-26: Synchronize capability slot revocation under exclusive slot lock */
    for (uint32_t c = 0; c < AV_MAX_CAPS; c++) {
        if (atomic_load_explicit(&v->caps[c].in_use, memory_order_acquire) &&
            v->caps[c].tenant_id == tenant_id) {
            av_slot_lock_exclusive(&v->caps[c]);
            atomic_store_explicit(&v->caps[c].rights_mask, 0ULL, memory_order_release);
            atomic_fetch_add_explicit(&v->caps[c].generation, 1u, memory_order_release);
            av_slot_unlock_exclusive(&v->caps[c], true);
        }
    }
    av_spec_barrier();
    if (!already) {
        uint8_t detail[32];
        memset(detail, 0, sizeof(detail));
        detail[0] = tenant_id;
        av_audit_append_locked(v, AV_AUDIT_QUARANTINE, tenant_id, tenant_id, detail);
    }
    pthread_mutex_unlock(&v->ctrl_lock);
    return AV_OK;
}

/* =========================================================================
 * Guard-Paged Atomic Generation-Tagged Memory Vouchers (SEC-25/38/40/41/45)
 * ========================================================================= */
static AvStatus av_voucher_alloc_internal(AvVisor *v, uint8_t tenant_id, const char *label,
                                          uint32_t len, uint64_t rights, bool kernel_only,
                                          AvVoucherHandle *out_handle) {
    if (!v || !v->ctrl_lock_inited || !label || !out_handle || len == 0) return AV_ERR_INVALID_ARG;
    if (tenant_id >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(tenant_id, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return AV_ERR_INVALID_ARG;
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire))
        return AV_ERR_QUARANTINED;

    /* SEC-40: Enforce monotone tenant rights ceiling on user voucher allocation */
    if (!kernel_only) {
        if (rights == 0ULL) return AV_ERR_INVALID_ARG;
        uint64_t t_rights = atomic_load_explicit(&v->tenants[tidx].rights_mask, memory_order_acquire);
        if ((rights & t_rights) != rights) {
            av_fuse_record_fault(v, tenant_id, 2);
            return AV_ERR_RIGHTS;
        }
    }

    size_t ps = av_page_size();
    if ((size_t)len > SIZE_MAX - 3u * ps) return AV_ERR_OVERFLOW;
    size_t payload_pages = ((size_t)len + ps - 1u) / ps;
    size_t payload_bytes = payload_pages * ps;
    size_t total_len = payload_bytes + 2u * ps; /* [PROT_NONE][payload][PROT_NONE] */

    void *base = mmap(NULL, total_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return AV_ERR_ALLOC;

    uint8_t *payload = (uint8_t *)base + ps;
    int prot = PROT_READ | ((rights & AV_RIGHT_WRITE) ? PROT_WRITE : 0);
    if (mprotect(payload, payload_bytes, PROT_READ | PROT_WRITE) != 0) {
        munmap(base, total_len);
        return AV_ERR_ALLOC;
    }
    memset(payload, 0, payload_bytes);

    /* SEC-38: Tag user-facing tenant voucher pages with tenant's hardware MPK key when active */
    int32_t pkey = (!kernel_only && v->hw_iso.hw_pku_available) ? v->tenants[tidx].pku_key : -1;
    if (pkey >= 1 && pkey <= 15) {
        if (syscall(SYS_pkey_mprotect, payload, payload_bytes, prot, (long)pkey) != 0) {
            munmap(base, total_len);
            return AV_ERR_ALLOC;
        }
    } else if (prot != (PROT_READ | PROT_WRITE)) {
        if (mprotect(payload, payload_bytes, prot) != 0) {
            munmap(base, total_len);
            return AV_ERR_ALLOC;
        }
    }

    /* SEC-25 & SEC-40: Synchronize slot reservation and re-check tenant rights under ctrl_lock */
    pthread_mutex_lock(&v->ctrl_lock);
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire)) {
        pthread_mutex_unlock(&v->ctrl_lock);
        munmap(base, total_len);
        return AV_ERR_QUARANTINED;
    }
    if (!kernel_only) {
        uint64_t t_rights_locked = atomic_load_explicit(&v->tenants[tidx].rights_mask, memory_order_acquire);
        if ((rights & t_rights_locked) != rights) {
            pthread_mutex_unlock(&v->ctrl_lock);
            munmap(base, total_len);
            av_fuse_record_fault(v, tenant_id, 2);
            return AV_ERR_RIGHTS;
        }
    }
    uint8_t slot = 0xFFu;
    for (uint8_t i = 0; i < AV_MAX_VOUCHERS; i++) {
        uint64_t m = atomic_load_explicit(&v->vouchers[i].meta, memory_order_acquire);
        if (!av_vmeta_active(m) && !av_vmeta_draining(m)) {
            slot = i;
            break;
        }
    }
    if (slot == 0xFFu) {
        pthread_mutex_unlock(&v->ctrl_lock);
        munmap(base, total_len);
        return AV_ERR_CAPACITY;
    }

    AvVoucher *vd = &v->vouchers[slot];
    uint64_t old_m = atomic_load_explicit(&vd->meta, memory_order_relaxed);
    uint16_t gen = av_vmeta_gen(old_m);
    gen = (gen == 0u) ? 1u : (uint16_t)(gen + 1u);
    if (gen == 0u) gen = 1u;

    vd->voucher_id = slot;
    vd->alloc_base = base;
    vd->alloc_len = total_len;
    vd->payload = payload;
    vd->payload_len = len;
    atomic_store_explicit(&vd->active_ops, 0u, memory_order_relaxed);
    snprintf(vd->label, sizeof(vd->label), "%s", label);
    atomic_store_explicit(&vd->rights, rights, memory_order_release);
    atomic_store_explicit(&vd->meta, av_vmeta_pack(true, kernel_only, tenant_id, gen), memory_order_release);
    pthread_mutex_unlock(&v->ctrl_lock);

    *out_handle = av_make_handle(tenant_id, slot, gen, 0u);
    return AV_OK;
}

/* SEC-45: Internal reclamation of kernel_only backing vouchers on pipe/VFS creation error paths */
static void av_voucher_free_kernel_internal(AvVisor *v, AvVoucherHandle handle) {
    if (!v || !v->ctrl_lock_inited) return;
    uint8_t vid  = av_handle_vid(handle);
    uint16_t gen = av_handle_gen(handle);
    uint8_t tid  = av_handle_tenant(handle);
    if (vid >= AV_MAX_VOUCHERS) return;
    uint32_t vidx = av_nospec_index(vid, AV_MAX_VOUCHERS);

    void *alloc_base = NULL;
    size_t alloc_len = 0;
    uint8_t *payload = NULL;
    uint32_t payload_len = 0;
    uint16_t ng = 0;
    bool reclaimed = false;

    pthread_mutex_lock(&v->ctrl_lock);
    AvVoucher *vd = &v->vouchers[vidx];
    uint64_t m = atomic_load_explicit(&vd->meta, memory_order_acquire);
    if (av_vmeta_active(m) && av_vmeta_kernel_only(m) &&
        av_vmeta_tenant(m) == tid && av_vmeta_gen(m) == gen) {
        ng = (uint16_t)(gen + 1u);
        if (ng == 0u) ng = 1u;
        /* CI-08: Publish inactive+draining with seq_cst BEFORE loading active_ops (Dekker).
         * Keep payload/payload_len/rights immutable until active_ops drains to 0. */
        atomic_store_explicit(&vd->meta, av_vmeta_pack_ex(false, true, true, tid, ng), memory_order_seq_cst);
        alloc_base = vd->alloc_base;
        alloc_len = vd->alloc_len;
        payload = vd->payload;
        payload_len = vd->payload_len;
        reclaimed = true;
    }
    pthread_mutex_unlock(&v->ctrl_lock);
    if (!reclaimed) return;

    uint32_t spins = 0u;
    while (atomic_load_explicit(&vd->active_ops, memory_order_seq_cst) != 0u) {
        av_cpu_relax();
        if ((++spins & 0x3FFu) == 0u) sched_yield();
    }
    /* Quiescent: zero concurrent readers/writers; draining bit blocks slot reuse. */
    atomic_store_explicit(&vd->rights, 0ULL, memory_order_release);
    vd->alloc_base = NULL;
    vd->alloc_len = 0;
    vd->payload = NULL;
    vd->payload_len = 0;
    if (payload && payload_len > 0) {
        size_t ps = av_page_size();
        size_t payload_bytes = ((size_t)payload_len + ps - 1u) / ps * ps;
        if (mprotect(payload, payload_bytes, PROT_READ | PROT_WRITE) == 0) {
            av_secure_zero(payload, payload_len);
        }
        (void)madvise(payload, payload_bytes, MADV_DONTNEED);
    }
    if (alloc_base) munmap(alloc_base, alloc_len);
    atomic_store_explicit(&vd->meta, av_vmeta_pack(false, false, tid, ng), memory_order_release);
}

AV_API AvStatus av_voucher_alloc(AvVisor *v, uint8_t tenant_id, const char *label,
                                 uint32_t len, uint64_t rights, AvVoucherHandle *out_handle) {
    return av_voucher_alloc_internal(v, tenant_id, label, len, rights, false, out_handle);
}

AV_API AvStatus av_voucher_revoke(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle,
                                  uint16_t *out_new_gen) {
    if (!v || !v->ctrl_lock_inited || caller_tenant >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(caller_tenant, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return AV_ERR_INVALID_ARG;
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire))
        return AV_ERR_QUARANTINED;

    uint8_t h_tid = av_handle_tenant(handle);
    uint8_t vid   = av_handle_vid(handle);
    uint16_t gen  = av_handle_gen(handle);

    if (vid >= AV_MAX_VOUCHERS) return AV_ERR_INVALID_ARG;
    uint32_t vidx = av_nospec_index(vid, AV_MAX_VOUCHERS);

    int fault_kind = 0;
    AvStatus err_st = AV_OK;
    uint16_t ng = 0;

    pthread_mutex_lock(&v->ctrl_lock);
    AvVoucher *vd = &v->vouchers[vidx];
    uint64_t m = atomic_load_explicit(&vd->meta, memory_order_acquire);
    if (!av_vmeta_active(m)) {
        err_st = AV_ERR_INVALID_ARG;
    } else if (av_vmeta_kernel_only(m)) {
        fault_kind = 2; err_st = AV_ERR_RIGHTS;
    } else if (av_vmeta_tenant(m) != caller_tenant || h_tid != caller_tenant) {
        fault_kind = 4; err_st = AV_ERR_TENANT_MISMATCH;
    } else if (av_vmeta_gen(m) != gen) {
        fault_kind = 3; err_st = AV_ERR_STALE_GEN;
    } else {
        ng = (uint16_t)(gen + 1u);
        if (ng == 0u) ng = 1u;
        atomic_store_explicit(&vd->meta, av_vmeta_pack(true, false, caller_tenant, ng), memory_order_release);
    }
    pthread_mutex_unlock(&v->ctrl_lock);

    if (err_st != AV_OK) {
        if (fault_kind != 0) av_fuse_record_fault(v, caller_tenant, fault_kind);
        return err_st;
    }
    if (out_new_gen) *out_new_gen = ng;
    return AV_OK;
}

AV_API AvStatus av_voucher_free(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle) {
    if (!v || !v->ctrl_lock_inited || caller_tenant >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(caller_tenant, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return AV_ERR_INVALID_ARG;
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire))
        return AV_ERR_QUARANTINED;

    uint8_t h_tid = av_handle_tenant(handle);
    uint8_t vid   = av_handle_vid(handle);
    uint16_t gen  = av_handle_gen(handle);

    if (vid >= AV_MAX_VOUCHERS) return AV_ERR_INVALID_ARG;
    uint32_t vidx = av_nospec_index(vid, AV_MAX_VOUCHERS);

    int fault_kind = 0;
    AvStatus err_st = AV_OK;
    void *alloc_base = NULL;
    size_t alloc_len = 0;
    uint8_t *payload = NULL;
    uint32_t payload_len = 0;
    uint16_t ng = 0;

    pthread_mutex_lock(&v->ctrl_lock);
    AvVoucher *vd = &v->vouchers[vidx];
    uint64_t m = atomic_load_explicit(&vd->meta, memory_order_acquire);
    if (!av_vmeta_active(m)) {
        err_st = AV_ERR_INVALID_ARG;
    } else if (av_vmeta_kernel_only(m)) {
        fault_kind = 2; err_st = AV_ERR_RIGHTS;
    } else if (av_vmeta_tenant(m) != caller_tenant || h_tid != caller_tenant) {
        fault_kind = 4; err_st = AV_ERR_TENANT_MISMATCH;
    } else if (av_vmeta_gen(m) != gen) {
        fault_kind = 3; err_st = AV_ERR_STALE_GEN;
    } else {
        ng = (uint16_t)(gen + 1u);
        if (ng == 0u) ng = 1u;
        /* CI-08: Mark inactive + draining with seq_cst so new pins fail immediately and
         * alloc cannot reuse slot yet, while keeping vd->payload/payload_len/rights immutable
         * until every already-pinned reader/writer drains active_ops to 0. */
        atomic_store_explicit(&vd->meta,
                              av_vmeta_pack_ex(false, false, true, caller_tenant, ng),
                              memory_order_seq_cst);
        alloc_base = vd->alloc_base;
        alloc_len = vd->alloc_len;
        payload = vd->payload;
        payload_len = vd->payload_len;
    }
    pthread_mutex_unlock(&v->ctrl_lock);

    if (err_st != AV_OK) {
        if (fault_kind != 0) av_fuse_record_fault(v, caller_tenant, fault_kind);
        return err_st;
    }

    /* SEC-25 / CI-08: Quiescent drain — wait until every concurrent reader/writer unpins this voucher */
    uint32_t spins = 0u;
    while (atomic_load_explicit(&vd->active_ops, memory_order_seq_cst) != 0u) {
        av_cpu_relax();
        if ((++spins & 0x3FFu) == 0u) sched_yield();
    }

    /* Now strictly quiescent: zero pointers/metadata before unmapping */
    atomic_store_explicit(&vd->rights, 0ULL, memory_order_release);
    vd->alloc_base = NULL;
    vd->alloc_len = 0;
    vd->payload = NULL;
    vd->payload_len = 0;

    if (payload && payload_len > 0) {
        size_t ps = av_page_size();
        size_t payload_bytes = ((size_t)payload_len + ps - 1u) / ps * ps;
        uint32_t saved_pkru = 0u;
        bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
        if (mprotect(payload, payload_bytes, PROT_READ | PROT_WRITE) == 0) {
            av_secure_zero(payload, payload_len);
        }
        av_pkru_exit(switched, saved_pkru);
        (void)madvise(payload, payload_bytes, MADV_DONTNEED);
    }
    if (alloc_base) {
        munmap(alloc_base, alloc_len);
    }

    /* Release draining bit so slot can be safely reused by future allocations */
    atomic_store_explicit(&vd->meta, av_vmeta_pack(false, false, caller_tenant, ng), memory_order_release);
    return AV_OK;
}

/* Lock-free voucher pin-and-resolve (SEC-25 / CI-08): prevents concurrent av_voucher_free UAF.
 * On AV_OK, caller MUST call av_voucher_unpin(out_vd) when finished accessing *out_ptr.
 */
static inline AvStatus av_voucher_pin_fast(AvVisor *v, uint8_t caller_tenant,
                                         AvVoucherHandle handle,
                                         uint32_t nbytes, uint64_t req_rights,
                                         bool allow_kernel_only,
                                         void **out_ptr, AvVoucher **out_vd) {
    uint8_t h_tid = av_handle_tenant(handle);
    uint8_t vid   = av_handle_vid(handle);
    uint16_t gen  = av_handle_gen(handle);
    uint32_t off  = av_handle_off(handle);

    if (vid >= AV_MAX_VOUCHERS) {
        av_fuse_record_fault(v, caller_tenant, 2);
        return AV_ERR_INVALID_ARG;
    }
    uint32_t vidx = av_nospec_index(vid, AV_MAX_VOUCHERS);
    AvVoucher *vd = &v->vouchers[vidx];
    uint64_t m = atomic_load_explicit(&vd->meta, memory_order_acquire);
    if (!av_vmeta_active(m)) {
        av_fuse_record_fault(v, caller_tenant, 2);
        return AV_ERR_INVALID_ARG;
    }
    if (av_vmeta_kernel_only(m) && !allow_kernel_only) {
        av_fuse_record_fault(v, caller_tenant, 2);
        return AV_ERR_RIGHTS;
    }
    if (av_vmeta_tenant(m) != caller_tenant || h_tid != caller_tenant) {
        av_fuse_record_fault(v, caller_tenant, 4);
        return AV_ERR_TENANT_MISMATCH;
    }
    if (av_vmeta_gen(m) != gen) {
        av_fuse_record_fault(v, caller_tenant, 3);
        return AV_ERR_STALE_GEN;
    }

    /* Pin with seq_cst BEFORE loading payload/payload_len, then re-verify meta (Dekker). */
    atomic_fetch_add_explicit(&vd->active_ops, 1u, memory_order_seq_cst);
    uint64_t m2 = atomic_load_explicit(&vd->meta, memory_order_seq_cst);
    if (m2 != m) {
        atomic_fetch_sub_explicit(&vd->active_ops, 1u, memory_order_release);
        av_fuse_record_fault(v, caller_tenant, av_vmeta_active(m2) ? 3 : 2);
        return av_vmeta_active(m2) ? AV_ERR_STALE_GEN : AV_ERR_INVALID_ARG;
    }

    uint64_t vrights = atomic_load_explicit(&vd->rights, memory_order_acquire);
    if ((vrights & req_rights) != req_rights) {
        atomic_fetch_sub_explicit(&vd->active_ops, 1u, memory_order_release);
        av_fuse_record_fault(v, caller_tenant, 2);
        return AV_ERR_RIGHTS;
    }
    uint8_t *base = vd->payload;
    uint32_t plen = vd->payload_len;
    if (!base || (uint64_t)off + (uint64_t)nbytes > (uint64_t)plen) {
        atomic_fetch_sub_explicit(&vd->active_ops, 1u, memory_order_release);
        av_fuse_record_fault(v, caller_tenant, 2);
        return AV_ERR_OOB;
    }
    *out_ptr = base + off;
    if (out_vd) *out_vd = vd;
    return AV_OK;
}

static inline void av_voucher_unpin(AvVoucher *vd) {
    if (vd) {
        atomic_fetch_sub_explicit(&vd->active_ops, 1u, memory_order_release);
    }
}

static AvStatus av_voucher_pin_checked(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle,
                                       uint32_t nbytes, uint64_t req_rights,
                                       bool allow_kernel_only,
                                       void **out_ptr, AvVoucher **out_vd) {
    if (!v || !out_ptr) return AV_ERR_INVALID_ARG;
    if (caller_tenant >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(caller_tenant, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return AV_ERR_INVALID_ARG;
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire))
        return AV_ERR_QUARANTINED;
    return av_voucher_pin_fast(v, caller_tenant, handle, nbytes, req_rights,
                               allow_kernel_only, out_ptr, out_vd);
}

/* SEC-41: Safe pinned memory voucher lease API (replaces unpinned av_voucher_get_ptr).
 * Keeps active_ops incremented until av_voucher_unpin_handle() is called, preventing
 * concurrent av_voucher_free() from unmapping memory under an active caller.
 */
AV_API AvStatus av_voucher_pin(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle,
                               uint32_t nbytes, uint64_t req_rights,
                               void **out_ptr, AvVoucherPin *out_pin) {
    if (!out_pin) return AV_ERR_INVALID_ARG;
    memset(out_pin, 0, sizeof(*out_pin));
    AvVoucher *vd = NULL;
    AvStatus st = av_voucher_pin_checked(v, caller_tenant, handle, nbytes, req_rights,
                                         false, out_ptr, &vd);
    if (st != AV_OK) return st;
    out_pin->active = 1u;
    out_pin->tenant_id = caller_tenant;
    out_pin->voucher_id = vd->voucher_id;
    out_pin->generation = av_handle_gen(handle);
    return AV_OK;
}

AV_API AvStatus av_voucher_unpin_handle(AvVisor *v, AvVoucherPin *pin) {
    if (!v || !pin || pin->active != 1u || pin->voucher_id >= AV_MAX_VOUCHERS) {
        return AV_ERR_INVALID_ARG;
    }
    uint32_t vidx = av_nospec_index(pin->voucher_id, AV_MAX_VOUCHERS);
    AvVoucher *vd = &v->vouchers[vidx];
    uint32_t cur = atomic_load_explicit(&vd->active_ops, memory_order_acquire);
    while (cur > 0u) {
        if (atomic_compare_exchange_weak_explicit(
                &vd->active_ops, &cur, cur - 1u,
                memory_order_release, memory_order_acquire)) {
            memset(pin, 0, sizeof(*pin));
            return AV_OK;
        }
    }
    memset(pin, 0, sizeof(*pin));
    return AV_ERR_INVALID_ARG;
}

AV_API AvStatus av_voucher_read(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle,
                                void *dst, uint32_t nbytes) {
    if (!dst && nbytes > 0) return AV_ERR_INVALID_ARG;
    void *ptr = NULL;
    AvVoucher *vd = NULL;
    AvStatus st = av_voucher_pin_checked(v, caller_tenant, handle, nbytes, AV_RIGHT_READ,
                                         false, &ptr, &vd);
    if (st != AV_OK) return st;
    if (nbytes > 0) {
        uint32_t saved_pkru = 0u;
        bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
        memcpy(dst, ptr, nbytes);
        av_pkru_exit(switched, saved_pkru);
    }
    av_voucher_unpin(vd);
    return AV_OK;
}

AV_API AvStatus av_voucher_write(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle,
                                 const void *src, uint32_t nbytes) {
    if (!src && nbytes > 0) return AV_ERR_INVALID_ARG;
    void *ptr = NULL;
    AvVoucher *vd = NULL;
    AvStatus st = av_voucher_pin_checked(v, caller_tenant, handle, nbytes, AV_RIGHT_WRITE,
                                         false, &ptr, &vd);
    if (st != AV_OK) return st;
    if (nbytes > 0) {
        uint32_t saved_pkru = 0u;
        bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
        memcpy(ptr, src, nbytes);
        av_pkru_exit(switched, saved_pkru);
    }
    av_voucher_unpin(vd);
    return AV_OK;
}

/* =========================================================================
 * Seal-Before-Verify Stella v5 Admission + O(1) Receipt Cache + Ed25519
 * ========================================================================= */
AV_API void av_stella_default_contract(StellaV5Contract *out_ct) {
    if (!out_ct) return;
    stella_v5_default_contract(out_ct);
}

AV_API const char *av_stella_error_name(StellaV5Error err) {
    return stella_v5_error_name(err);
}

typedef struct {
    const StellaV5Contract *contract;
    StellaV5VerifyResult   *vres;
} AvVerifyCtx;

static int av_stella_verify_cb(const uint8_t *sealed_ro_bytes, uint32_t code_len,
                               void *ctx, const char **out_reason) {
    AvVerifyCtx *vc = (AvVerifyCtx *)ctx;
    int32_t ok = stella_v5_verify_reentrant(sealed_ro_bytes, (size_t)code_len,
                                            vc->contract, vc->vres, NULL, 0);
    if (!ok) {
        if (out_reason) *out_reason = stella_v5_error_name(vc->vres->err);
        return (vc->vres->err != 0) ? vc->vres->err : -1;
    }
    return 0;
}

/* Canonical padding-free deterministic serialization of StellaV5Contract (SEC-37 incl. dict_slot_cap) */
static void av_hash_contract(const StellaV5Contract *ct, uint8_t out[32]) {
    static const char DOMAIN_TAG[28] = "AUFHEBER-VISOR-V41-CONTRACT";
    uint8_t buf[28u + V5_MAX_SLICES + V5_MAX_SLICES + (V5_MAX_SLICES * 8u) +
                (V5_MAX_DICTS * 8u) + 4u + 4u + 3u];
    size_t pos = 0;
    memcpy(buf + pos, DOMAIN_TAG, sizeof(DOMAIN_TAG)); pos += sizeof(DOMAIN_TAG);
    memcpy(buf + pos, ct->slice_is_ro, V5_MAX_SLICES); pos += V5_MAX_SLICES;
    memcpy(buf + pos, ct->slice_elem_size, V5_MAX_SLICES); pos += V5_MAX_SLICES;
    for (size_t i = 0; i < V5_MAX_SLICES; i++) {
        av_put_le64(buf + pos, (uint64_t)ct->slice_cap_bytes[i]);
        pos += 8u;
    }
    for (size_t d = 0; d < V5_MAX_DICTS; d++) {
        av_put_le64(buf + pos, ct->dict_slot_cap[d]);
        pos += 8u;
    }
    av_put_le32(buf + pos, ct->n_slices); pos += 4u;
    av_put_le32(buf + pos, ct->n_dicts);  pos += 4u;
    buf[pos++] = ct->require_fuel_on_backedges;
    buf[pos++] = ct->allow_callee_saved_prologue;
    buf[pos++] = ct->decode_only_mode;
    ns_sha256(buf, pos, out);
}

#define AV_RECEIPT_MSG_LEN 107u
static void av_receipt_payload_bytes(const AvReceipt *r, uint8_t out[AV_RECEIPT_MSG_LEN]) {
    static const char DOMAIN_TAG[26] = "AUFHEBER-VISOR-V4-RECEIPT";
    size_t pos = 0;
    memcpy(out + pos, DOMAIN_TAG, sizeof(DOMAIN_TAG)); pos += sizeof(DOMAIN_TAG);
    out[pos++] = r->tenant_id;
    memcpy(out + pos, r->code_sha256, 32);               pos += 32u;
    memcpy(out + pos, r->contract_sha256, 32);           pos += 32u;
    av_put_le64(out + pos, r->cfg_topology_hash);        pos += 8u;
    av_put_le32(out + pos, (uint32_t)r->seals_verified); pos += 4u;
    av_put_le32(out + pos, r->code_len);                 pos += 4u;
}

static uint32_t av_receipt_bucket_hash(uint8_t tenant_id, const uint8_t code_hash[32],
                                       const uint8_t ct_hash[32]) {
    uint64_t h = 14695981039346656037ULL ^ (uint64_t)tenant_id;
    h *= 1099511628211ULL;
    for (uint32_t i = 0; i < 8u; i++) {
        h ^= (uint64_t)code_hash[i] ^ ((uint64_t)ct_hash[i] << 8);
        h *= 1099511628211ULL;
    }
    return (uint32_t)(h & (uint64_t)AV_RECEIPT_BUCKET_MASK);
}

/* Caller MUST hold v->ctrl_lock */
static void av_receipt_index_rebuild_locked(AvVisor *v) {
    for (uint32_t b = 0; b < AV_RECEIPT_BUCKETS; b++) {
        v->receipt_buckets[b] = -1;
    }
    for (uint32_t i = 0; i < v->n_receipts; i++) {
        const AvReceipt *r = &v->receipt_cache[i];
        if (r->valid != 1u) continue;
        uint32_t b = av_receipt_bucket_hash(r->tenant_id, r->code_sha256, r->contract_sha256);
        for (uint32_t p = 0; p < AV_RECEIPT_BUCKETS; p++) {
            uint32_t slot = (b + p) & AV_RECEIPT_BUCKET_MASK;
            if (v->receipt_buckets[slot] < 0) {
                v->receipt_buckets[slot] = (int16_t)i;
                break;
            }
        }
    }
}

static uint8_t av_contract_is_stateful(const StellaV5Contract *ct) {
    uint32_t ns = (ct->n_slices <= V5_MAX_SLICES) ? ct->n_slices : V5_MAX_SLICES;
    for (uint32_t i = 0; i < ns; i++) {
        if (!ct->slice_is_ro[i]) return 1u;
    }
    return (ct->n_dicts > 0u) ? 1u : 0u;
}

AV_API AvStatus av_receipt_verify(const AvVisor *v, const AvReceipt *r,
                                  const uint8_t *code, uint32_t code_len) {
    if (!v || !r || r->valid != 1u || !code || code_len == 0 || code_len > V5_MAX_CODE_BYTES)
        return AV_ERR_RECEIPT_INVALID;
    if (r->code_len != code_len) return AV_ERR_RECEIPT_INVALID;
    if (!av_ct_eq(r->issuer_pk, v->ed25519_pk, 32)) return AV_ERR_RECEIPT_INVALID;
    uint8_t digest[32];
    ns_sha256(code, code_len, digest);
    if (!av_ct_eq(digest, r->code_sha256, 32)) return AV_ERR_RECEIPT_INVALID;
    uint8_t msg[AV_RECEIPT_MSG_LEN];
    av_receipt_payload_bytes(r, msg);
    if (!ns_ed25519_verify(msg, sizeof(msg), r->issuer_pk, r->signature))
        return AV_ERR_RECEIPT_INVALID;
    return AV_OK;
}

AV_API AvStatus av_cap_admit_build(AvVisor *v, uint8_t tenant_id, uint32_t cap_id,
                                   uint32_t build_idx, const char *label,
                                   const uint8_t *code, uint32_t code_len,
                                   const StellaV5Contract *contract,
                                   SolV5CapEnv *state_env,
                                   StellaV5VerifyResult *out_vres,
                                   AvReceipt *out_receipt) {
    if (!v || !v->ctrl_lock_inited || !label || !code || code_len == 0 || !contract)
        return AV_ERR_INVALID_ARG;
    if (code_len > V5_MAX_CODE_BYTES) {
        if (tenant_id < AV_MAX_TENANTS) av_fuse_record_fault(v, tenant_id, 2);
        return AV_ERR_INVALID_ARG;
    }
    if (tenant_id >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(tenant_id, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return AV_ERR_INVALID_ARG;
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire))
        return AV_ERR_QUARANTINED;
    if (cap_id >= AV_MAX_CAPS || build_idx >= 2u) return AV_ERR_CAPACITY;
    uint32_t cidx = av_nospec_index(cap_id, AV_MAX_CAPS);

    if (contract->decode_only_mode != 0u) {
        av_fuse_record_fault(v, tenant_id, 1);
        return AV_ERR_INVALID_ARG;
    }

    /* SEC-24 & SEC-37: Strictly validate contract bounds and runtime SolV5CapEnv backing capacity */
    AvStatus cv_st = av_validate_contract_and_env(contract, state_env);
    if (cv_st != AV_OK) {
        av_fuse_record_fault(v, tenant_id, 2);
        return cv_st;
    }

    uint8_t code_hash[32], ct_hash[32];
    ns_sha256(code, code_len, code_hash);
    av_hash_contract(contract, ct_hash);

    /* Fast path: check tenant ownership + O(1) warm receipt cache under ctrl_lock */
    pthread_mutex_lock(&v->ctrl_lock);
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire)) {
        pthread_mutex_unlock(&v->ctrl_lock);
        return AV_ERR_QUARANTINED;
    }
    AvCapSlot *slot = &v->caps[cidx];
    if ((atomic_load_explicit(&slot->in_use, memory_order_acquire) && slot->tenant_id != tenant_id) ||
        (v->builds[cidx][build_idx].valid && v->builds[cidx][build_idx].tenant_id != tenant_id)) {
        pthread_mutex_unlock(&v->ctrl_lock);
        av_fuse_record_fault(v, tenant_id, 4);
        return AV_ERR_TENANT_MISMATCH;
    }

    uint32_t b0 = av_receipt_bucket_hash(tenant_id, code_hash, ct_hash);
    for (uint32_t p = 0; p < AV_RECEIPT_BUCKETS; p++) {
        int16_t ridx = v->receipt_buckets[(b0 + p) & AV_RECEIPT_BUCKET_MASK];
        if (ridx < 0) break;
        const AvReceipt *cr = &v->receipt_cache[(uint32_t)ridx];
        if (cr->valid == 1u &&
            cr->tenant_id == tenant_id &&
            cr->code_len == code_len &&
            av_ct_eq(cr->code_sha256, code_hash, 32) &&
            av_ct_eq(cr->contract_sha256, ct_hash, 32)) {
            const AvAdmittedBuild *ab = &v->builds[cidx][build_idx];
            if (ab->valid &&
                ab->tenant_id == tenant_id &&
                av_ct_eq(ab->receipt.code_sha256, code_hash, 32) &&
                av_ct_eq(ab->receipt.contract_sha256, ct_hash, 32)) {
                /* Keep state_env synchronized if this build is currently active */
                if (atomic_load_explicit(&slot->in_use, memory_order_acquire) &&
                    atomic_load_explicit(&slot->active_build_idx, memory_order_acquire) == build_idx &&
                    slot->state_env != state_env) {
                    av_slot_lock_exclusive(slot);
                    slot->state_env = state_env;
                    av_slot_unlock_exclusive(slot, false);
                }
                StellaV5VerifyResult vres_copy = ab->vres;
                AvReceipt rec_copy = *cr;
                pthread_mutex_unlock(&v->ctrl_lock);
                atomic_fetch_add_explicit(&v->total_warm_receipt_hits, 1ULL, memory_order_relaxed);
                if (out_vres) *out_vres = vres_copy;
                if (out_receipt) *out_receipt = rec_copy;
                return AV_OK_WARM_RECEIPT;
            }
        }
    }
    pthread_mutex_unlock(&v->ctrl_lock);

    /* Cold Seal-Before-Verify + Stella v5 verification (run outside ctrl_lock) */
    StellaV5VerifyResult vres;
    memset(&vres, 0, sizeof(vres));
    AvVerifyCtx vc = { .contract = contract, .vres = &vres };

    AlkahestSealedCode sc = alkahest_seal_admit_rx(label, code, code_len,
                                                   av_stella_verify_cb, &vc,
                                                   v->strict_baremetal);
    if (out_vres) *out_vres = vres;

    if (!sc.admitted) {
        int fault_kind = (vres.err == V5_ERR_SYSCALL_OR_INT) ? 1 : 2;
        av_fuse_record_fault(v, tenant_id, fault_kind);
        return (sc.verify_status != 0) ? AV_ERR_STELLA_REJECT : AV_ERR_SEAL_FAIL;
    }

    AvReceipt rec;
    memset(&rec, 0, sizeof(rec));
    rec.valid = 1u;
    rec.tenant_id = tenant_id;
    memcpy(rec.code_sha256, code_hash, 32);
    memcpy(rec.contract_sha256, ct_hash, 32);
    rec.cfg_topology_hash = vres.cfg_topology_hash;
    rec.seals_verified = sc.seals_verified;
    rec.code_len = code_len;
    memcpy(rec.issuer_pk, v->ed25519_pk, 32);
    uint8_t msg[AV_RECEIPT_MSG_LEN];
    av_receipt_payload_bytes(&rec, msg);
    ns_ed25519_sign(msg, sizeof(msg), v->ed25519_seed, v->ed25519_pk, rec.signature);

    uint8_t stateful = av_contract_is_stateful(contract);
    AlkahestSealedCode old_sealed;
    bool has_old_sealed = false;
    memset(&old_sealed, 0, sizeof(old_sealed));

    /* Commit under ctrl_lock -> slot_lock_exclusive (SEC-26 & SEC-36) */
    pthread_mutex_lock(&v->ctrl_lock);
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire)) {
        pthread_mutex_unlock(&v->ctrl_lock);
        av_release_sealed_code(v, &sc);
        return AV_ERR_QUARANTINED;
    }
    if ((atomic_load_explicit(&slot->in_use, memory_order_acquire) && slot->tenant_id != tenant_id) ||
        (v->builds[cidx][build_idx].valid && v->builds[cidx][build_idx].tenant_id != tenant_id)) {
        pthread_mutex_unlock(&v->ctrl_lock);
        av_release_sealed_code(v, &sc);
        av_fuse_record_fault(v, tenant_id, 4);
        return AV_ERR_TENANT_MISMATCH;
    }

    av_slot_lock_exclusive(slot);
    if (v->builds[cidx][build_idx].valid) {
        old_sealed = v->builds[cidx][build_idx].sealed;
        has_old_sealed = true;
    }
    v->builds[cidx][build_idx].valid = true;
    v->builds[cidx][build_idx].tenant_id = tenant_id;
    v->builds[cidx][build_idx].is_stateful = stateful;
    v->builds[cidx][build_idx].contract = *contract;
    v->builds[cidx][build_idx].sealed = sc;
    v->builds[cidx][build_idx].vres = vres;
    v->builds[cidx][build_idx].receipt = rec;
    snprintf(v->builds[cidx][build_idx].label, sizeof(v->builds[cidx][build_idx].label), "%s", label);

    uint8_t was_in_use = atomic_load_explicit(&slot->in_use, memory_order_relaxed);
    uint32_t cur_active = atomic_load_explicit(&slot->active_build_idx, memory_order_relaxed);

    /* SEC-36: Activate slot on initial admission, OR refresh entry_rx/state_env if replacing
     * the currently active build_idx (whether 0 or 1). Never yank active_build_idx away from
     * an active build when staging the inactive standby build! */
    if (!was_in_use || cur_active == build_idx) {
        uint64_t t_rights = atomic_load_explicit(&v->tenants[tidx].rights_mask, memory_order_acquire);
        slot->cap_id = cap_id;
        atomic_fetch_add_explicit(&slot->generation, 1u, memory_order_release);
        atomic_store_explicit(&slot->rights_mask,
                              (t_rights & (AV_RIGHT_EXEC | AV_RIGHT_PROMOTE)),
                              memory_order_release);
        atomic_store_explicit(&slot->entry_rx, sc.rx_addr, memory_order_release);
        slot->state_env = state_env;
        atomic_store_explicit(&slot->active_build_idx, build_idx, memory_order_release);
        slot->tenant_id = tenant_id;
        atomic_store_explicit(&slot->in_use, 1u, memory_order_release);
        /* Slot requires exclusive execution if EITHER admitted build is stateful */
        uint8_t other = 1u - (uint8_t)build_idx;
        uint8_t any_stateful = stateful | (v->builds[cidx][other].valid ? v->builds[cidx][other].is_stateful : 0u);
        atomic_store_explicit(&slot->is_stateful, any_stateful, memory_order_release);
    } else if (stateful) {
        atomic_store_explicit(&slot->is_stateful, 1u, memory_order_release);
    }
    av_slot_unlock_exclusive(slot, true);

    /* Update ring cache + O(1) hash index + audit log under ctrl_lock */
    v->receipt_cache[v->receipt_cursor] = rec;
    v->receipt_cursor = (v->receipt_cursor + 1u) % AV_MAX_RECEIPTS;
    if (v->n_receipts < AV_MAX_RECEIPTS) v->n_receipts++;
    av_receipt_index_rebuild_locked(v);

    av_audit_append_locked(v, AV_AUDIT_CAP_ADMIT, tenant_id, cap_id, code_hash);
    pthread_mutex_unlock(&v->ctrl_lock);

    /* Release replaced RX mapping only AFTER slot->entry_rx has been updated & readers drained */
    if (has_old_sealed) {
        av_release_sealed_code(v, &old_sealed);
    }

    atomic_fetch_add_explicit(&v->total_cold_admissions, 1ULL, memory_order_relaxed);
    if (out_receipt) *out_receipt = rec;
    return AV_OK;
}

AV_API AvStatus av_bridge_admit(AvVisor *v, uint8_t tenant_id, uint32_t bridge_id,
                                const char *label,
                                const uint8_t *code, uint32_t code_len,
                                const StellaV5Contract *contract,
                                StellaV5VerifyResult *out_vres,
                                AvReceipt *out_receipt) {
    if (!v || !v->ctrl_lock_inited || !label || !code || code_len == 0 || !contract)
        return AV_ERR_INVALID_ARG;
    if (code_len > V5_MAX_CODE_BYTES) {
        if (tenant_id < AV_MAX_TENANTS) av_fuse_record_fault(v, tenant_id, 2);
        return AV_ERR_INVALID_ARG;
    }
    if (tenant_id >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(tenant_id, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return AV_ERR_INVALID_ARG;
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire))
        return AV_ERR_QUARANTINED;
    if (bridge_id >= AV_MAX_BRIDGES) return AV_ERR_CAPACITY;
    uint32_t bidx = av_nospec_index(bridge_id, AV_MAX_BRIDGES);

    uint64_t t_rights = atomic_load_explicit(&v->tenants[tidx].rights_mask, memory_order_acquire);
    if (!(t_rights & AV_RIGHT_PROMOTE)) {
        av_fuse_record_fault(v, tenant_id, 2);
        return AV_ERR_RIGHTS;
    }
    if (contract->decode_only_mode != 0u) {
        av_fuse_record_fault(v, tenant_id, 1);
        return AV_ERR_INVALID_ARG;
    }
    AvStatus cv_st = av_validate_contract_only(contract);
    if (cv_st != AV_OK) {
        av_fuse_record_fault(v, tenant_id, 2);
        return cv_st;
    }

    pthread_mutex_lock(&v->ctrl_lock);
    bool owner_mismatch = (v->bridges[bidx].valid && v->bridges[bidx].tenant_id != tenant_id);
    pthread_mutex_unlock(&v->ctrl_lock);
    if (owner_mismatch) {
        av_fuse_record_fault(v, tenant_id, 4);
        return AV_ERR_TENANT_MISMATCH;
    }

    StellaV5VerifyResult vres;
    memset(&vres, 0, sizeof(vres));
    AvVerifyCtx vc = { .contract = contract, .vres = &vres };

    AlkahestSealedCode sc = alkahest_seal_admit_rx(label, code, code_len,
                                                   av_stella_verify_cb, &vc,
                                                   v->strict_baremetal);
    if (out_vres) *out_vres = vres;
    if (!sc.admitted) {
        int fault_kind = (vres.err == V5_ERR_SYSCALL_OR_INT) ? 1 : 2;
        av_fuse_record_fault(v, tenant_id, fault_kind);
        return (sc.verify_status != 0) ? AV_ERR_STELLA_REJECT : AV_ERR_SEAL_FAIL;
    }

    uint8_t code_hash[32], ct_hash[32];
    ns_sha256(code, code_len, code_hash);
    av_hash_contract(contract, ct_hash);

    AvReceipt rec;
    memset(&rec, 0, sizeof(rec));
    rec.valid = 1u;
    rec.tenant_id = tenant_id;
    memcpy(rec.code_sha256, code_hash, 32);
    memcpy(rec.contract_sha256, ct_hash, 32);
    rec.cfg_topology_hash = vres.cfg_topology_hash;
    rec.seals_verified = sc.seals_verified;
    rec.code_len = code_len;
    memcpy(rec.issuer_pk, v->ed25519_pk, 32);
    uint8_t msg[AV_RECEIPT_MSG_LEN];
    av_receipt_payload_bytes(&rec, msg);
    ns_ed25519_sign(msg, sizeof(msg), v->ed25519_seed, v->ed25519_pk, rec.signature);

    AlkahestSealedCode old_sealed;
    bool has_old = false;
    memset(&old_sealed, 0, sizeof(old_sealed));

    pthread_mutex_lock(&v->ctrl_lock);
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire)) {
        pthread_mutex_unlock(&v->ctrl_lock);
        av_release_sealed_code(v, &sc);
        return AV_ERR_QUARANTINED;
    }
    if (v->bridges[bidx].valid && v->bridges[bidx].tenant_id != tenant_id) {
        pthread_mutex_unlock(&v->ctrl_lock);
        av_release_sealed_code(v, &sc);
        av_fuse_record_fault(v, tenant_id, 4);
        return AV_ERR_TENANT_MISMATCH;
    }
    if (v->bridges[bidx].valid) {
        old_sealed = v->bridges[bidx].sealed;
        has_old = true;
    }
    v->bridges[bidx].valid = true;
    v->bridges[bidx].tenant_id = tenant_id;
    v->bridges[bidx].contract = *contract;
    v->bridges[bidx].sealed = sc;
    v->bridges[bidx].vres = vres;
    v->bridges[bidx].receipt = rec;
    snprintf(v->bridges[bidx].label, sizeof(v->bridges[bidx].label), "%s", label);

    av_audit_append_locked(v, AV_AUDIT_BRIDGE_ADMIT, tenant_id, bridge_id, code_hash);
    pthread_mutex_unlock(&v->ctrl_lock);

    if (has_old) av_release_sealed_code(v, &old_sealed);
    if (out_receipt) *out_receipt = rec;
    return AV_OK;
}

/* =========================================================================
 * DAD Clickless Unimodular Live Service Swap (SEC-26 & SEC-39 Rollback)
 * ========================================================================= */
#define AV_DAD_STACK_SNAP_BYTES 4096u
#define AV_DAD_MAX_SNAP_BYTES   65536u

AV_API AvStatus av_cap_live_swap_dad(AvVisor *v, uint8_t caller_tenant, uint32_t cap_id,
                                     uint32_t target_build_idx,
                                     uint32_t bridge_id,
                                     uint32_t swap_flags,
                                     uint64_t *out_swap_ns) {
    if (!v || !v->ctrl_lock_inited || caller_tenant >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(caller_tenant, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return AV_ERR_INVALID_ARG;
    if (cap_id >= AV_MAX_CAPS || target_build_idx >= 2u) return AV_ERR_INVALID_ARG;

    uint32_t cidx = av_nospec_index(cap_id, AV_MAX_CAPS);
    int fault_kind = 0;
    AvStatus err_st = AV_OK;
    uint64_t dt_ns = 0ULL;

    /* Acquire ctrl_lock -> slot_lock_exclusive so bridge, target build, and quarantine cannot race */
    pthread_mutex_lock(&v->ctrl_lock);
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire)) {
        pthread_mutex_unlock(&v->ctrl_lock);
        return AV_ERR_QUARANTINED;
    }

    AvCapSlot *slot = &v->caps[cidx];
    if (!atomic_load_explicit(&slot->in_use, memory_order_acquire)) {
        pthread_mutex_unlock(&v->ctrl_lock);
        return AV_ERR_INVALID_ARG;
    }
    if (slot->tenant_id != caller_tenant) {
        pthread_mutex_unlock(&v->ctrl_lock);
        av_fuse_record_fault(v, caller_tenant, 4);
        return AV_ERR_TENANT_MISMATCH;
    }

    uint64_t t_rights = atomic_load_explicit(&v->tenants[tidx].rights_mask, memory_order_acquire);
    uint64_t s_rights = atomic_load_explicit(&slot->rights_mask, memory_order_acquire);
    if (!(t_rights & AV_RIGHT_PROMOTE) || !(s_rights & AV_RIGHT_PROMOTE)) {
        pthread_mutex_unlock(&v->ctrl_lock);
        av_fuse_record_fault(v, caller_tenant, 2);
        return AV_ERR_RIGHTS;
    }
    if (!v->builds[cidx][target_build_idx].valid ||
        v->builds[cidx][target_build_idx].tenant_id != caller_tenant) {
        pthread_mutex_unlock(&v->ctrl_lock);
        return AV_ERR_INVALID_ARG;
    }

    AvStellaKernelFn tau_fn = NULL;
    const AvAdmittedBridge *br_ptr = NULL;
    if (bridge_id != AV_BRIDGE_NONE) {
        if (bridge_id >= AV_MAX_BRIDGES) {
            pthread_mutex_unlock(&v->ctrl_lock);
            return AV_ERR_INVALID_ARG;
        }
        uint32_t bidx = av_nospec_index(bridge_id, AV_MAX_BRIDGES);
        if (!v->bridges[bidx].valid) {
            pthread_mutex_unlock(&v->ctrl_lock);
            return AV_ERR_INVALID_ARG;
        }
        const AvAdmittedBridge *br = &v->bridges[bidx];
        if (br->tenant_id != caller_tenant) {
            pthread_mutex_unlock(&v->ctrl_lock);
            av_fuse_record_fault(v, caller_tenant, 4);
            return AV_ERR_TENANT_MISMATCH;
        }
        if (!br->sealed.admitted || !br->sealed.rx_addr) {
            pthread_mutex_unlock(&v->ctrl_lock);
            return AV_ERR_SEAL_FAIL;
        }
        br_ptr = br;
        tau_fn = (AvStellaKernelFn)br->sealed.rx_addr;
    }

    uint64_t t0 = av_now_ns();
    av_slot_lock_exclusive(slot);

    uint32_t cur_build = atomic_load_explicit(&slot->active_build_idx, memory_order_relaxed);
    if (tau_fn == NULL && target_build_idx != cur_build &&
        !(swap_flags & AV_SWAP_FLAG_ALLOW_UNBRIDGED)) {
        err_st = AV_ERR_BRIDGE_REQUIRED;
        fault_kind = 2;
        av_slot_unlock_exclusive(slot, false);
        pthread_mutex_unlock(&v->ctrl_lock);
        av_fuse_record_fault(v, caller_tenant, fault_kind);
        return err_st;
    }

    /* Validate target contract AND bridge contract against slot->state_env before running bridge */
    AvStatus env_ok = av_validate_contract_and_env(&v->builds[cidx][target_build_idx].contract,
                                                   slot->state_env);
    if (env_ok == AV_OK && br_ptr != NULL) {
        env_ok = av_validate_contract_and_env(&br_ptr->contract, slot->state_env);
    }
    if (env_ok != AV_OK) {
        av_slot_unlock_exclusive(slot, false);
        pthread_mutex_unlock(&v->ctrl_lock);
        av_fuse_record_fault(v, caller_tenant, 2);
        return env_ok;
    }

    /* SEC-39: Snapshot writable slice state before running tau_fn; on bridge trap/failure,
     * roll back slices and abort swap without flipping entry_rx or generation. */
    if (tau_fn != NULL && slot->state_env != NULL) {
        SolV5CapEnv *env = slot->state_env;
        const StellaV5Contract *bct = &br_ptr->contract;
        uint8_t stack_snap[AV_DAD_STACK_SNAP_BYTES];
        uint8_t *snap_buf = stack_snap;
        bool snap_heap = false;
        size_t slice_snap_off[V5_MAX_SLICES];
        size_t slice_snap_len[V5_MAX_SLICES];
        int64_t orig_len[V5_MAX_SLICES];
        size_t total_snap = 0u;

        for (uint32_t i = 0; i < bct->n_slices; i++) {
            slice_snap_off[i] = 0u;
            slice_snap_len[i] = 0u;
            orig_len[i] = env->slices[i].len;
            if (!bct->slice_is_ro[i] && env->slices[i].data != NULL && env->slices[i].cap > 0) {
                uint64_t nb = (uint64_t)env->slices[i].cap * (uint64_t)bct->slice_elem_size[i];
                if (nb <= (uint64_t)(AV_DAD_MAX_SNAP_BYTES - total_snap)) {
                    slice_snap_off[i] = total_snap;
                    slice_snap_len[i] = (size_t)nb;
                    total_snap += (size_t)nb;
                }
            }
        }
        if (total_snap > AV_DAD_STACK_SNAP_BYTES) {
            snap_buf = (uint8_t *)malloc(total_snap);
            if (snap_buf) {
                snap_heap = true;
            } else {
                total_snap = 0u;
            }
        }
        if (total_snap > 0u) {
            uint32_t saved_pkru = 0u;
            bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
            for (uint32_t i = 0; i < bct->n_slices; i++) {
                if (slice_snap_len[i] > 0u) {
                    memcpy(snap_buf + slice_snap_off[i], env->slices[i].data, slice_snap_len[i]);
                }
            }
            av_pkru_exit(switched, saved_pkru);
        }

        env->status = SOL_V5_OK;
        (void)av_invoke_stella_codelet(v, caller_tenant, tau_fn, env, 1024);
        int64_t bridge_status = env->status;
        if (bridge_status != SOL_V5_OK) {
            if (total_snap > 0u) {
                uint32_t saved_pkru = 0u;
                bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
                for (uint32_t i = 0; i < bct->n_slices; i++) {
                    if (slice_snap_len[i] > 0u) {
                        memcpy(env->slices[i].data, snap_buf + slice_snap_off[i], slice_snap_len[i]);
                    }
                    env->slices[i].len = orig_len[i];
                }
                av_pkru_exit(switched, saved_pkru);
            }
            if (snap_heap) free(snap_buf);
            av_slot_unlock_exclusive(slot, false);
            pthread_mutex_unlock(&v->ctrl_lock);
            int fk = (bridge_status == SOL_V5_TRAP_FUEL_EXHAUSTED) ? 5 : 2;
            av_fuse_record_fault(v, caller_tenant, fk);
            return (bridge_status == SOL_V5_TRAP_FUEL_EXHAUSTED)
                       ? AV_ERR_FUEL_EXHAUSTED
                       : AV_ERR_BRIDGE_FAILED;
        }
        if (snap_heap) free(snap_buf);
    }

    atomic_store_explicit(&slot->entry_rx,
                          v->builds[cidx][target_build_idx].sealed.rx_addr,
                          memory_order_release);
    atomic_store_explicit(&slot->active_build_idx, target_build_idx, memory_order_release);
    atomic_fetch_add_explicit(&slot->generation, 1u, memory_order_release);
    uint64_t cur_swaps = atomic_load_explicit(&slot->swaps, memory_order_relaxed);
    atomic_store_explicit(&slot->swaps, cur_swaps + 1ULL, memory_order_relaxed);

    av_slot_unlock_exclusive(slot, true);
    uint64_t t1 = av_now_ns();
    dt_ns = t1 - t0;

    /* SEC-27: Log into bounded SHA-256 chain up to AV_AUDIT_LOG_CAP; explicitly track overflow */
    av_audit_append_locked(v, AV_AUDIT_DAD_SWAP, caller_tenant, cap_id,
                           v->builds[cidx][target_build_idx].receipt.code_sha256);
    pthread_mutex_unlock(&v->ctrl_lock);

    if (out_swap_ns) *out_swap_ns = dt_ns;
    return AV_OK;
}

/* =========================================================================
 * Zero-Copy Visor-Private Pipe & Capability VFS (SEC-45 Error-Path Cleanup)
 * ========================================================================= */
AV_API AvStatus av_pipe_create(AvVisor *v, uint8_t tenant_id, const char *label,
                               uint32_t *out_pipe_id) {
    if (!v || !v->ctrl_lock_inited || !label || !out_pipe_id) return AV_ERR_INVALID_ARG;
    if (tenant_id >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(tenant_id, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return AV_ERR_INVALID_ARG;
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire))
        return AV_ERR_QUARANTINED;

    AvVoucherHandle ring_vh = 0;
    AvStatus st = av_voucher_alloc_internal(
        v, tenant_id, label, AV_PIPE_CAPACITY,
        AV_RIGHT_READ | AV_RIGHT_WRITE | AV_RIGHT_PIPE, true, &ring_vh);
    if (st != AV_OK) return st;

    void *rptr = NULL;
    AvVoucher *rvd = NULL;
    st = av_voucher_pin_fast(v, tenant_id, ring_vh, AV_PIPE_CAPACITY,
                             AV_RIGHT_READ | AV_RIGHT_WRITE | AV_RIGHT_PIPE, true, &rptr, &rvd);
    if (st != AV_OK) {
        av_voucher_free_kernel_internal(v, ring_vh);
        return st;
    }
    av_voucher_unpin(rvd);

    pthread_mutex_lock(&v->ctrl_lock);
    for (uint32_t i = 0; i < AV_MAX_PIPES; i++) {
        if (!v->pipes[i].active) {
            AvPipeMeta *pm = &v->pipes[i];
            atomic_store_explicit(&pm->head, 0ULL, memory_order_relaxed);
            atomic_store_explicit(&pm->tail, 0ULL, memory_order_relaxed);
            atomic_store_explicit(&pm->prod_lock, 0u, memory_order_relaxed);
            atomic_store_explicit(&pm->cons_lock, 0u, memory_order_relaxed);
            pm->tenant_id = tenant_id;
            pm->generation++;
            if (pm->generation == 0) pm->generation = 1u;
            pm->ring_voucher = ring_vh;
            pm->ring_ptr = (uint8_t *)rptr;
            snprintf(pm->label, sizeof(pm->label), "%s", label);
            pm->active = true;
            *out_pipe_id = i;
            pthread_mutex_unlock(&v->ctrl_lock);
            return AV_OK;
        }
    }
    pthread_mutex_unlock(&v->ctrl_lock);
    av_voucher_free_kernel_internal(v, ring_vh);
    return AV_ERR_CAPACITY;
}

AV_API AvStatus av_vfs_create_file(AvVisor *v, uint8_t tenant_id, const char *path,
                                   const void *initial_data, uint32_t len, uint32_t *out_fd) {
    if (!v || !v->ctrl_lock_inited || !path || !out_fd || len > AV_VFS_FILE_CAP)
        return AV_ERR_INVALID_ARG;
    /* SEC-29: Reject NULL initial_data when len > 0 */
    if (!initial_data && len > 0u) return AV_ERR_INVALID_ARG;
    size_t plen = strlen(path);
    if (plen == 0 || plen >= AV_VFS_PATH_MAX) return AV_ERR_INVALID_ARG;
    if (tenant_id >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(tenant_id, AV_MAX_TENANTS);
    if (!v->tenants[tidx].active) return AV_ERR_INVALID_ARG;
    if (atomic_load_explicit(&v->tenants[tidx].fuse.tripped, memory_order_acquire))
        return AV_ERR_QUARANTINED;

    uint64_t ph = av_fnv1a_64(path, plen);

    /* SEC-29: Reject duplicate paths within same tenant BEFORE allocating backing voucher */
    pthread_mutex_lock(&v->ctrl_lock);
    for (uint32_t i = 0; i < AV_MAX_VFS_FILES; i++) {
        const AvVfsFile *vf = &v->vfs[i];
        if (vf->active && vf->tenant_id == tenant_id &&
            vf->path_len == (uint16_t)plen && vf->path_hash == ph &&
            memcmp(vf->path, path, plen) == 0) {
            pthread_mutex_unlock(&v->ctrl_lock);
            return AV_ERR_ALREADY_EXISTS;
        }
    }
    pthread_mutex_unlock(&v->ctrl_lock);

    AvVoucherHandle vh = 0;
    AvStatus st = av_voucher_alloc_internal(
        v, tenant_id, path, AV_VFS_FILE_CAP,
        AV_RIGHT_READ | AV_RIGHT_WRITE | AV_RIGHT_VFS, true, &vh);
    if (st != AV_OK) return st;

    void *dst = NULL;
    AvVoucher *bvd = NULL;
    st = av_voucher_pin_fast(v, tenant_id, vh, AV_VFS_FILE_CAP,
                             AV_RIGHT_READ | AV_RIGHT_WRITE | AV_RIGHT_VFS, true, &dst, &bvd);
    if (st != AV_OK) {
        av_voucher_free_kernel_internal(v, vh);
        return st;
    }
    if (initial_data && len > 0) {
        memcpy(dst, initial_data, len);
    }
    av_voucher_unpin(bvd);

    pthread_mutex_lock(&v->ctrl_lock);
    /* Re-check duplicate path under ctrl_lock against concurrent create */
    for (uint32_t i = 0; i < AV_MAX_VFS_FILES; i++) {
        const AvVfsFile *vf = &v->vfs[i];
        if (vf->active && vf->tenant_id == tenant_id &&
            vf->path_len == (uint16_t)plen && vf->path_hash == ph &&
            memcmp(vf->path, path, plen) == 0) {
            pthread_mutex_unlock(&v->ctrl_lock);
            av_voucher_free_kernel_internal(v, vh);
            return AV_ERR_ALREADY_EXISTS;
        }
    }
    for (uint32_t i = 0; i < AV_MAX_VFS_FILES; i++) {
        if (!v->vfs[i].active) {
            v->vfs[i].tenant_id = tenant_id;
            v->vfs[i].path_len = (uint16_t)plen;
            v->vfs[i].path_hash = ph;
            snprintf(v->vfs[i].path, sizeof(v->vfs[i].path), "%s", path);
            v->vfs[i].backing_voucher = vh;
            v->vfs[i].backing_ptr = (uint8_t *)dst;
            atomic_store_explicit(&v->vfs[i].size_bytes, len, memory_order_release);
            atomic_store_explicit(&v->vfs[i].io_lock, 0u, memory_order_release);
            atomic_store_explicit(&v->vfs[i].mtime_ns, av_now_ns(), memory_order_release);
            v->vfs[i].active = true;
            *out_fd = i;
            pthread_mutex_unlock(&v->ctrl_lock);
            return AV_OK;
        }
    }
    pthread_mutex_unlock(&v->ctrl_lock);
    av_voucher_free_kernel_internal(v, vh);
    return AV_ERR_CAPACITY;
}

/* =========================================================================
 * Internal Fast-Path Zero-Trap Syscall Core (Shared by Single & Batch Ring)
 * ========================================================================= */
static inline AvStatus av_syscall_exec_one(AvVisor *v, AvTenant *t, uint8_t caller_tenant,
                                           uint64_t t_rights, AvSyscallNum sysno,
                                           uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                           int64_t *out_ret) {
    switch (sysno) {
        case AV_SYS_GETPID:
            *out_ret = (int64_t)t->virtual_pid;
            return AV_OK;

        case AV_SYS_CLOCK_FAST: {
            if (!(t_rights & AV_RIGHT_CLOCK)) return AV_ERR_RIGHTS;
            *out_ret = (int64_t)av_now_ns();
            return AV_OK;
        }

        case AV_SYS_PIPE_WRITE: {
            if (!(t_rights & AV_RIGHT_PIPE)) return AV_ERR_RIGHTS;
            if (a0 >= AV_MAX_PIPES || a2 > AV_PIPE_CAPACITY) return AV_ERR_INVALID_ARG;
            uint32_t pidx = av_nospec_index((uint32_t)a0, AV_MAX_PIPES);
            AvVoucherHandle src_vh = (AvVoucherHandle)a1;
            uint32_t nbytes = (uint32_t)a2;
            AvPipeMeta *pm = &v->pipes[pidx];
            if (!pm->active) return AV_ERR_INVALID_ARG;
            if (pm->tenant_id != caller_tenant) {
                av_fuse_record_fault(v, caller_tenant, 4);
                return AV_ERR_TENANT_MISMATCH;
            }
            void *src_ptr = NULL;
            AvVoucher *src_vd = NULL;
            AvStatus st = av_voucher_pin_fast(v, caller_tenant, src_vh, nbytes,
                                              AV_RIGHT_READ, false, &src_ptr, &src_vd);
            if (st != AV_OK) return st;

            /* Validate backing kernel-only voucher generation in O(1) */
            uint8_t rvid = av_handle_vid(pm->ring_voucher);
            uint64_t rm = atomic_load_explicit(&v->vouchers[av_nospec_index(rvid, AV_MAX_VOUCHERS)].meta,
                                               memory_order_acquire);
            if (!av_vmeta_active(rm) || av_vmeta_gen(rm) != av_handle_gen(pm->ring_voucher) || !pm->ring_ptr) {
                av_voucher_unpin(src_vd);
                return AV_ERR_STALE_GEN;
            }

            /* SEC-30: Producer lock makes same-tenant multi-thread writes race-free */
            av_spin_lock(&pm->prod_lock);
            uint64_t head = atomic_load_explicit(&pm->head, memory_order_relaxed);
            uint64_t tail = atomic_load_explicit(&pm->tail, memory_order_acquire);
            uint64_t used = head - tail;
            if (used > AV_PIPE_CAPACITY || (uint64_t)nbytes > (AV_PIPE_CAPACITY - used)) {
                av_spin_unlock(&pm->prod_lock);
                av_voucher_unpin(src_vd);
                return AV_ERR_PIPE_FULL;
            }

            uint8_t *ring = pm->ring_ptr;
            const uint8_t *src = (const uint8_t *)src_ptr;
            uint32_t idx = (uint32_t)(head & (uint64_t)AV_PIPE_MASK);
            uint32_t first = AV_PIPE_CAPACITY - idx;
            if (nbytes > 0) {
                uint32_t saved_pkru = 0u;
                bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
                if (first >= nbytes) {
                    memcpy(ring + idx, src, nbytes);
                } else {
                    memcpy(ring + idx, src, first);
                    memcpy(ring, src + first, nbytes - first);
                }
                av_pkru_exit(switched, saved_pkru);
            }
            atomic_store_explicit(&pm->head, head + (uint64_t)nbytes, memory_order_release);
            av_spin_unlock(&pm->prod_lock);
            av_voucher_unpin(src_vd);
            *out_ret = (int64_t)nbytes;
            return AV_OK;
        }

        case AV_SYS_PIPE_READ: {
            if (!(t_rights & AV_RIGHT_PIPE)) return AV_ERR_RIGHTS;
            if (a0 >= AV_MAX_PIPES || a2 > AV_PIPE_CAPACITY) return AV_ERR_INVALID_ARG;
            uint32_t pidx = av_nospec_index((uint32_t)a0, AV_MAX_PIPES);
            AvVoucherHandle dst_vh = (AvVoucherHandle)a1;
            uint32_t nbytes = (uint32_t)a2;
            AvPipeMeta *pm = &v->pipes[pidx];
            if (!pm->active) return AV_ERR_INVALID_ARG;
            if (pm->tenant_id != caller_tenant) {
                av_fuse_record_fault(v, caller_tenant, 4);
                return AV_ERR_TENANT_MISMATCH;
            }
            void *dst_ptr = NULL;
            AvVoucher *dst_vd = NULL;
            AvStatus st = av_voucher_pin_fast(v, caller_tenant, dst_vh, nbytes,
                                              AV_RIGHT_WRITE, false, &dst_ptr, &dst_vd);
            if (st != AV_OK) return st;

            uint8_t rvid = av_handle_vid(pm->ring_voucher);
            uint64_t rm = atomic_load_explicit(&v->vouchers[av_nospec_index(rvid, AV_MAX_VOUCHERS)].meta,
                                               memory_order_acquire);
            if (!av_vmeta_active(rm) || av_vmeta_gen(rm) != av_handle_gen(pm->ring_voucher) || !pm->ring_ptr) {
                av_voucher_unpin(dst_vd);
                return AV_ERR_STALE_GEN;
            }

            /* SEC-30: Consumer lock makes same-tenant multi-thread reads race-free */
            av_spin_lock(&pm->cons_lock);
            uint64_t tail = atomic_load_explicit(&pm->tail, memory_order_relaxed);
            uint64_t head = atomic_load_explicit(&pm->head, memory_order_acquire);
            uint64_t avail = head - tail;
            if (avail < (uint64_t)nbytes) {
                av_spin_unlock(&pm->cons_lock);
                av_voucher_unpin(dst_vd);
                return AV_ERR_PIPE_EMPTY;
            }

            const uint8_t *ring = pm->ring_ptr;
            uint8_t *dst = (uint8_t *)dst_ptr;
            uint32_t idx = (uint32_t)(tail & (uint64_t)AV_PIPE_MASK);
            uint32_t first = AV_PIPE_CAPACITY - idx;
            if (nbytes > 0) {
                uint32_t saved_pkru = 0u;
                bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
                if (first >= nbytes) {
                    memcpy(dst, ring + idx, nbytes);
                } else {
                    memcpy(dst, ring + idx, first);
                    memcpy(dst + first, ring, nbytes - first);
                }
                av_pkru_exit(switched, saved_pkru);
            }
            atomic_store_explicit(&pm->tail, tail + (uint64_t)nbytes, memory_order_release);
            av_spin_unlock(&pm->cons_lock);
            av_voucher_unpin(dst_vd);
            *out_ret = (int64_t)nbytes;
            return AV_OK;
        }

        case AV_SYS_VFS_OPEN: {
            if (!(t_rights & AV_RIGHT_VFS)) return AV_ERR_RIGHTS;
            AvVoucherHandle path_vh = (AvVoucherHandle)a0;
            if (a1 == 0 || a1 >= AV_VFS_PATH_MAX) return AV_ERR_INVALID_ARG;
            uint32_t path_len = (uint32_t)a1;
            void *path_ptr = NULL;
            AvVoucher *path_vd = NULL;
            AvStatus st = av_voucher_pin_fast(v, caller_tenant, path_vh, path_len,
                                              AV_RIGHT_READ, false, &path_ptr, &path_vd);
            if (st != AV_OK) return st;

            uint32_t saved_pkru = 0u;
            bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
            uint64_t ph = av_fnv1a_64(path_ptr, path_len);
            int64_t found_fd = -1;
            for (uint32_t i = 0; i < AV_MAX_VFS_FILES; i++) {
                const AvVfsFile *vf = &v->vfs[i];
                if (vf->active && vf->tenant_id == caller_tenant &&
                    vf->path_len == path_len && vf->path_hash == ph &&
                    memcmp(vf->path, path_ptr, path_len) == 0) {
                    found_fd = (int64_t)i;
                    break;
                }
            }
            av_pkru_exit(switched, saved_pkru);
            av_voucher_unpin(path_vd);
            if (found_fd >= 0) {
                *out_ret = found_fd;
                return AV_OK;
            }
            return AV_ERR_VFS_NOT_FOUND;
        }

        case AV_SYS_VFS_READ: {
            if (!(t_rights & AV_RIGHT_VFS)) return AV_ERR_RIGHTS;
            if (a0 >= AV_MAX_VFS_FILES || a2 > AV_VFS_FILE_CAP || a3 > AV_VFS_FILE_CAP)
                return AV_ERR_INVALID_ARG;
            uint32_t fd = av_nospec_index((uint32_t)a0, AV_MAX_VFS_FILES);
            AvVoucherHandle dst_vh = (AvVoucherHandle)a1;
            uint32_t nbytes = (uint32_t)a2;
            uint32_t off = (uint32_t)a3;
            AvVfsFile *vf = &v->vfs[fd];
            if (!vf->active) return AV_ERR_VFS_NOT_FOUND;
            if (vf->tenant_id != caller_tenant) {
                av_fuse_record_fault(v, caller_tenant, 4);
                return AV_ERR_TENANT_MISMATCH;
            }

            /* SEC-29: Validate dst_vh BEFORE EOF early return so invalid/cross-tenant handles fail closed */
            uint32_t cur_size = atomic_load_explicit(&vf->size_bytes, memory_order_acquire);
            uint32_t to_read = (off >= cur_size) ? 0u : (cur_size - off);
            if (to_read > nbytes) to_read = nbytes;

            void *dst_ptr = NULL;
            AvVoucher *dst_vd = NULL;
            AvStatus st = av_voucher_pin_fast(v, caller_tenant, dst_vh, to_read,
                                              AV_RIGHT_WRITE, false, &dst_ptr, &dst_vd);
            if (st != AV_OK) return st;

            uint8_t bvid = av_handle_vid(vf->backing_voucher);
            uint64_t bm = atomic_load_explicit(&v->vouchers[av_nospec_index(bvid, AV_MAX_VOUCHERS)].meta,
                                               memory_order_acquire);
            if (!av_vmeta_active(bm) || av_vmeta_gen(bm) != av_handle_gen(vf->backing_voucher) || !vf->backing_ptr) {
                av_voucher_unpin(dst_vd);
                return AV_ERR_STALE_GEN;
            }

            if (to_read > 0) {
                av_spin_lock(&vf->io_lock);
                uint32_t sz_locked = atomic_load_explicit(&vf->size_bytes, memory_order_acquire);
                uint32_t actual = (off >= sz_locked) ? 0u : (sz_locked - off);
                if (actual > to_read) actual = to_read;
                if (actual > 0) {
                    uint32_t saved_pkru = 0u;
                    bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
                    memcpy(dst_ptr, vf->backing_ptr + off, actual);
                    av_pkru_exit(switched, saved_pkru);
                }
                av_spin_unlock(&vf->io_lock);
                to_read = actual;
            }
            av_voucher_unpin(dst_vd);
            *out_ret = (int64_t)to_read;
            return AV_OK;
        }

        case AV_SYS_VFS_PREAD_PATH: {
            if (!(t_rights & AV_RIGHT_VFS)) return AV_ERR_RIGHTS;
            AvVoucherHandle path_vh = (AvVoucherHandle)a0;
            if (a1 == 0 || a1 >= AV_VFS_PATH_MAX || a3 > AV_VFS_FILE_CAP) return AV_ERR_INVALID_ARG;
            uint32_t path_len = (uint32_t)a1;
            AvVoucherHandle dst_vh = (AvVoucherHandle)a2;
            uint32_t nbytes = (uint32_t)a3;

            void *path_ptr = NULL;
            AvVoucher *path_vd = NULL;
            AvStatus st = av_voucher_pin_fast(v, caller_tenant, path_vh, path_len,
                                              AV_RIGHT_READ, false, &path_ptr, &path_vd);
            if (st != AV_OK) return st;

            uint32_t saved_pkru = 0u;
            bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
            uint64_t ph = av_fnv1a_64(path_ptr, path_len);
            AvVfsFile *vf = NULL;
            for (uint32_t i = 0; i < AV_MAX_VFS_FILES; i++) {
                AvVfsFile *cand = &v->vfs[i];
                if (cand->active && cand->tenant_id == caller_tenant &&
                    cand->path_len == path_len && cand->path_hash == ph &&
                    memcmp(cand->path, path_ptr, path_len) == 0) {
                    vf = cand;
                    break;
                }
            }
            av_pkru_exit(switched, saved_pkru);
            av_voucher_unpin(path_vd);
            if (!vf) return AV_ERR_VFS_NOT_FOUND;

            uint32_t cur_size = atomic_load_explicit(&vf->size_bytes, memory_order_acquire);
            uint32_t to_read = (cur_size < nbytes) ? cur_size : nbytes;
            void *dst_ptr = NULL;
            AvVoucher *dst_vd = NULL;
            st = av_voucher_pin_fast(v, caller_tenant, dst_vh, to_read,
                                     AV_RIGHT_WRITE, false, &dst_ptr, &dst_vd);
            if (st != AV_OK) return st;

            uint8_t bvid = av_handle_vid(vf->backing_voucher);
            uint64_t bm = atomic_load_explicit(&v->vouchers[av_nospec_index(bvid, AV_MAX_VOUCHERS)].meta,
                                               memory_order_acquire);
            if (!av_vmeta_active(bm) || av_vmeta_gen(bm) != av_handle_gen(vf->backing_voucher) || !vf->backing_ptr) {
                av_voucher_unpin(dst_vd);
                return AV_ERR_STALE_GEN;
            }

            if (to_read > 0) {
                av_spin_lock(&vf->io_lock);
                uint32_t sz_locked = atomic_load_explicit(&vf->size_bytes, memory_order_acquire);
                uint32_t actual = (sz_locked < to_read) ? sz_locked : to_read;
                if (actual > 0) {
                    uint32_t saved_pkru2 = 0u;
                    bool switched2 = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru2);
                    memcpy(dst_ptr, vf->backing_ptr, actual);
                    av_pkru_exit(switched2, saved_pkru2);
                }
                av_spin_unlock(&vf->io_lock);
                to_read = actual;
            }
            av_voucher_unpin(dst_vd);
            *out_ret = (int64_t)to_read;
            return AV_OK;
        }

        case AV_SYS_VFS_WRITE: {
            if (!(t_rights & AV_RIGHT_VFS) || !(t_rights & AV_RIGHT_WRITE))
                return AV_ERR_RIGHTS;
            if (a0 >= AV_MAX_VFS_FILES || a2 > AV_VFS_FILE_CAP || a3 > AV_VFS_FILE_CAP)
                return AV_ERR_INVALID_ARG;
            uint32_t fd = av_nospec_index((uint32_t)a0, AV_MAX_VFS_FILES);
            AvVoucherHandle src_vh = (AvVoucherHandle)a1;
            uint32_t nbytes = (uint32_t)a2;
            uint32_t off = (uint32_t)a3;
            AvVfsFile *vf = &v->vfs[fd];
            if (!vf->active) return AV_ERR_VFS_NOT_FOUND;
            if (vf->tenant_id != caller_tenant) {
                av_fuse_record_fault(v, caller_tenant, 4);
                return AV_ERR_TENANT_MISMATCH;
            }
            if (nbytes > AV_VFS_FILE_CAP - off) {
                av_fuse_record_fault(v, caller_tenant, 2);
                return AV_ERR_OOB;
            }

            void *src_ptr = NULL;
            AvVoucher *src_vd = NULL;
            AvStatus st = av_voucher_pin_fast(v, caller_tenant, src_vh, nbytes,
                                              AV_RIGHT_READ, false, &src_ptr, &src_vd);
            if (st != AV_OK) return st;

            AvVoucherHandle vh_off = 0;
            if (!av_handle_add_offset(vf->backing_voucher, off, &vh_off)) {
                av_voucher_unpin(src_vd);
                return AV_ERR_OVERFLOW;
            }

            void *dst_ptr = NULL;
            AvVoucher *dst_vd = NULL;
            st = av_voucher_pin_fast(v, caller_tenant, vh_off, nbytes,
                                     AV_RIGHT_WRITE | AV_RIGHT_VFS, true, &dst_ptr, &dst_vd);
            if (st != AV_OK) {
                av_voucher_unpin(src_vd);
                return st;
            }
            av_spin_lock(&vf->io_lock);
            if (nbytes > 0) {
                uint32_t saved_pkru = 0u;
                bool switched = av_pkru_enter_tenant_voucher(v, caller_tenant, &saved_pkru);
                memcpy(dst_ptr, src_ptr, nbytes);
                av_pkru_exit(switched, saved_pkru);
            }
            uint32_t prev_sz = atomic_load_explicit(&vf->size_bytes, memory_order_relaxed);
            if (off + nbytes > prev_sz) {
                atomic_store_explicit(&vf->size_bytes, off + nbytes, memory_order_release);
            }
            atomic_store_explicit(&vf->mtime_ns, av_now_ns(), memory_order_release);
            av_spin_unlock(&vf->io_lock);

            av_voucher_unpin(dst_vd);
            av_voucher_unpin(src_vd);
            *out_ret = (int64_t)nbytes;
            return AV_OK;
        }

        case AV_SYS_VFS_STAT: {
            if (!(t_rights & AV_RIGHT_VFS)) return AV_ERR_RIGHTS;
            if (a0 >= AV_MAX_VFS_FILES) return AV_ERR_INVALID_ARG;
            uint32_t fd = av_nospec_index((uint32_t)a0, AV_MAX_VFS_FILES);
            if (!v->vfs[fd].active) return AV_ERR_VFS_NOT_FOUND;
            if (v->vfs[fd].tenant_id != caller_tenant) {
                av_fuse_record_fault(v, caller_tenant, 4);
                return AV_ERR_TENANT_MISMATCH;
            }
            *out_ret = (int64_t)atomic_load_explicit(&v->vfs[fd].size_bytes, memory_order_acquire);
            return AV_OK;
        }

        case AV_SYS_EXEC_CAP:
        case AV_SYS_EXEC_CAP_BATCH: {
            if (!(t_rights & AV_RIGHT_EXEC)) return AV_ERR_RIGHTS;
            if (a0 >= AV_MAX_CAPS) return AV_ERR_INVALID_ARG;
            uint32_t cidx = av_nospec_index((uint32_t)a0, AV_MAX_CAPS);

            /* SEC-28: Check 64-bit a2 BEFORE narrowing to uint32_t AND enforce cumulative fuel cap */
            if (sysno == AV_SYS_EXEC_CAP_BATCH && (a2 == 0ULL || a2 > 4096ULL)) {
                av_fuse_record_fault(v, caller_tenant, 5);
                return AV_ERR_INVALID_ARG;
            }
            int64_t fuel = (int64_t)a1;
            uint32_t iters = (sysno == AV_SYS_EXEC_CAP_BATCH) ? (uint32_t)a2 : 1u;
            if (fuel <= 0 || fuel > AV_MAX_FUEL_BUDGET ||
                (uint64_t)fuel > (uint64_t)AV_MAX_FUEL_BUDGET / (uint64_t)iters) {
                av_fuse_record_fault(v, caller_tenant, 5);
                return AV_ERR_INVALID_ARG;
            }

            AvCapSlot *slot = &v->caps[cidx];
            if (!atomic_load_explicit(&slot->in_use, memory_order_acquire)) return AV_ERR_INVALID_ARG;
            if (slot->tenant_id != caller_tenant) {
                av_fuse_record_fault(v, caller_tenant, 4);
                return AV_ERR_TENANT_MISMATCH;
            }

            bool exclusive = (atomic_load_explicit(&slot->is_stateful, memory_order_acquire) != 0u);
            if (exclusive) {
                av_slot_lock_exclusive(slot);
            } else {
                av_slot_lock_shared(slot);
                /* SEC-26: If a concurrent admission promoted slot to stateful, upgrade to exclusive */
                if (atomic_load_explicit(&slot->is_stateful, memory_order_acquire) != 0u) {
                    av_slot_unlock_shared(slot);
                    exclusive = true;
                    av_slot_lock_exclusive(slot);
                }
            }

            /* SEC-26: Re-check quarantine, ownership, and rights INSIDE slot lock */
            if (atomic_load_explicit(&t->fuse.tripped, memory_order_acquire)) {
                if (exclusive) av_slot_unlock_exclusive(slot, false);
                else av_slot_unlock_shared(slot);
                return AV_ERR_QUARANTINED;
            }
            uint64_t s_rights = atomic_load_explicit(&slot->rights_mask, memory_order_acquire);
            if (!atomic_load_explicit(&slot->in_use, memory_order_acquire) ||
                slot->tenant_id != caller_tenant || !(s_rights & AV_RIGHT_EXEC)) {
                if (exclusive) av_slot_unlock_exclusive(slot, false);
                else av_slot_unlock_shared(slot);
                return AV_ERR_RIGHTS;
            }

            AvStellaKernelFn fn = (AvStellaKernelFn)atomic_load_explicit(&slot->entry_rx, memory_order_acquire);
            SolV5CapEnv *env = slot->state_env;
            uint32_t ab_idx = atomic_load_explicit(&slot->active_build_idx, memory_order_acquire);
            if (!fn || !env || ab_idx >= 2u || !v->builds[cidx][ab_idx].valid) {
                if (exclusive) av_slot_unlock_exclusive(slot, false);
                else av_slot_unlock_shared(slot);
                return AV_ERR_INVALID_ARG;
            }

            /* SEC-24 & SEC-37: Re-verify runtime SolV5CapEnv descriptors against active build contract */
            AvStatus env_st = av_validate_contract_and_env(&v->builds[cidx][ab_idx].contract, env);
            if (env_st != AV_OK) {
                if (exclusive) av_slot_unlock_exclusive(slot, false);
                else av_slot_unlock_shared(slot);
                av_fuse_record_fault(v, caller_tenant, 2);
                return env_st;
            }

            int64_t r = 0;
            int64_t env_status = SOL_V5_OK;
            uint32_t done = 0u;
            for (; done < iters; done++) {
                env->status = SOL_V5_OK;
                r = av_invoke_stella_codelet(v, caller_tenant, fn, env, fuel);
                env_status = env->status;
                if (env_status != SOL_V5_OK) {
                    done++;
                    break;
                }
            }

            if (exclusive) {
                uint64_t inv = atomic_load_explicit(&slot->invocations, memory_order_relaxed);
                atomic_store_explicit(&slot->invocations, inv + (uint64_t)done, memory_order_relaxed);
                av_slot_unlock_exclusive(slot, false);
            } else {
                atomic_fetch_add_explicit(&slot->invocations, (uint64_t)done, memory_order_relaxed);
                av_slot_unlock_shared(slot);
            }

            if (env_status == SOL_V5_TRAP_FUEL_EXHAUSTED) {
                av_fuse_record_fault(v, caller_tenant, 5);
                *out_ret = r;
                return AV_ERR_FUEL_EXHAUSTED;
            }
            *out_ret = r;
            return AV_OK;
        }

        default:
            return AV_ERR_INVALID_ARG;
    }
}

AV_API AvStatus av_syscall_dispatch(AvVisor *v, uint8_t caller_tenant, AvSyscallNum sysno,
                                    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                    int64_t *out_ret) {
    if (!v || !out_ret) return AV_ERR_INVALID_ARG;
    if (caller_tenant >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(caller_tenant, AV_MAX_TENANTS);
    AvTenant *t = &v->tenants[tidx];
    if (!t->active) return AV_ERR_INVALID_ARG;
    /* Acquire rights_mask BEFORE fuse.tripped (reverse of av_tenant_quarantine's
     * tripped=true -> rights_mask=0 store order) so a concurrent quarantine cannot
     * surface as a spurious AV_ERR_RIGHTS instead of AV_ERR_QUARANTINED. */
    uint64_t t_rights = atomic_load_explicit(&t->rights_mask, memory_order_acquire);
    if (atomic_load_explicit(&t->fuse.tripped, memory_order_acquire))
        return AV_ERR_QUARANTINED;

    atomic_fetch_add_explicit(&t->dissolved_syscalls, 1ULL, memory_order_relaxed);

    return av_syscall_exec_one(v, t, caller_tenant, t_rights, sysno, a0, a1, a2, a3, out_ret);
}

/* Zero-Trap Capability SQE/CQE Submission Ring */
AV_API AvStatus av_syscall_batch(AvVisor *v, uint8_t caller_tenant,
                                 const AvSqe *sqes, AvCqe *cqes,
                                 uint32_t count, uint32_t *out_completed) {
    if (!v || !sqes || !cqes || count == 0u || count > AV_BATCH_MAX)
        return AV_ERR_INVALID_ARG;
    if (caller_tenant >= AV_MAX_TENANTS) return AV_ERR_INVALID_ARG;
    uint32_t tidx = av_nospec_index(caller_tenant, AV_MAX_TENANTS);
    AvTenant *t = &v->tenants[tidx];
    if (!t->active) return AV_ERR_INVALID_ARG;
    uint64_t t_rights = atomic_load_explicit(&t->rights_mask, memory_order_acquire);
    if (atomic_load_explicit(&t->fuse.tripped, memory_order_acquire)) {
        for (uint32_t j = 0u; j < count; j++) {
            cqes[j].status = AV_ERR_QUARANTINED;
            cqes[j].ret = 0;
        }
        if (out_completed) *out_completed = 0u;
        return AV_ERR_QUARANTINED;
    }

    uint32_t completed = 0u;

    for (uint32_t i = 0; i < count; i++) {
        /* SEC-35: Check fuse on EVERY iteration so cross-thread quarantine halts even AV_OK streaks */
        if (atomic_load_explicit(&t->fuse.tripped, memory_order_acquire)) {
            for (uint32_t j = i; j < count; j++) {
                cqes[j].status = AV_ERR_QUARANTINED;
                cqes[j].ret = 0;
            }
            break;
        }
        int64_t ret = 0;
        AvStatus st = av_syscall_exec_one(v, t, caller_tenant, t_rights,
                                          sqes[i].sysno, sqes[i].a0, sqes[i].a1,
                                          sqes[i].a2, sqes[i].a3, &ret);
        cqes[i].status = st;
        cqes[i].ret = ret;
        completed++;

        if (st != AV_OK) {
            if (atomic_load_explicit(&t->fuse.tripped, memory_order_acquire)) {
                for (uint32_t j = i + 1u; j < count; j++) {
                    cqes[j].status = AV_ERR_QUARANTINED;
                    cqes[j].ret = 0;
                }
                break;
            }
            t_rights = atomic_load_explicit(&t->rights_mask, memory_order_acquire);
        }
    }

    atomic_fetch_add_explicit(&t->dissolved_syscalls, (uint64_t)completed, memory_order_relaxed);
    atomic_fetch_add_explicit(&v->total_batch_dispatches, 1ULL, memory_order_relaxed);
    if (out_completed) *out_completed = completed;
    return atomic_load_explicit(&t->fuse.tripped, memory_order_acquire) ? AV_ERR_QUARANTINED : AV_OK;
}

/* =========================================================================
 * Constant-Time Timing Audit: RDTSCP Dudect Welch t-Test Auditor
 * ========================================================================= */
static int av_cmp_u64(const void *a, const void *b) {
    uint64_t ua = *(const uint64_t *)a;
    uint64_t ub = *(const uint64_t *)b;
    return (ua < ub) ? -1 : (ua > ub ? 1 : 0);
}

static AvDudectResult av_dudect_compute(uint64_t *a, uint64_t *b, uint32_t n) {
    AvDudectResult r;
    memset(&r, 0, sizeof(r));
    r.samples_per_class = n;
    if (n < 20u) return r;

    qsort(a, n, sizeof(uint64_t), av_cmp_u64);
    qsort(b, n, sizeof(uint64_t), av_cmp_u64);

    /* Dudect standard percentile cropping (drop lowest 5% and highest 10% preemption outliers) */
    uint32_t lo = n / 20u;
    uint32_t hi = n - (n / 10u);
    if (hi <= lo + 2u) { lo = 0u; hi = n; }
    uint32_t m = hi - lo;
    r.cropped_per_class = m;

    double sum_a = 0.0, sum_b = 0.0;
    for (uint32_t i = lo; i < hi; i++) {
        sum_a += (double)a[i];
        sum_b += (double)b[i];
    }
    double ma = sum_a / (double)m;
    double mb = sum_b / (double)m;

    double va = 0.0, vb = 0.0;
    for (uint32_t i = lo; i < hi; i++) {
        double da = (double)a[i] - ma;
        double db = (double)b[i] - mb;
        va += da * da;
        vb += db * db;
    }
    va /= (double)(m - 1u);
    vb /= (double)(m - 1u);

    r.mean_class_a_cycles = ma;
    r.mean_class_b_cycles = mb;
    r.sd_class_a_cycles = sqrt(va);
    r.sd_class_b_cycles = sqrt(vb);

    double se = sqrt((va + vb) / (double)m);
    if (se > 1e-12) {
        r.welch_t = (ma - mb) / se;
    } else {
        r.welch_t = (ma == mb) ? 0.0 : ((ma > mb) ? 999.0 : -999.0);
    }
    r.abs_welch_t = fabs(r.welch_t);
    double sp = sqrt(0.5 * (va + vb));
    r.cohens_d = (sp > 1e-12) ? ((ma - mb) / sp) : 0.0;
    r.leak_detected = (r.abs_welch_t > 4.5);
    return r;
}

static AvDudectResult av_dudect_run_cmp_harness(bool use_ct, uint32_t samples_per_class) {
    if (samples_per_class < 100u) samples_per_class = 100u;
    if (samples_per_class > 50000u) samples_per_class = 50000u;

    uint64_t *ta = (uint64_t *)calloc(samples_per_class, sizeof(uint64_t));
    uint64_t *tb = (uint64_t *)calloc(samples_per_class, sizeof(uint64_t));
    if (!ta || !tb) {
        free(ta); free(tb);
        AvDudectResult empty; memset(&empty, 0, sizeof(empty)); return empty;
    }

    __attribute__((aligned(64))) uint8_t secret[256];
    __attribute__((aligned(64))) uint8_t work[256];
    for (uint32_t i = 0; i < 256u; i++) {
        secret[i] = (uint8_t)(i * 37u + 13u);
        work[i]   = secret[i];
    }

    volatile uint64_t sink = 0;
    for (uint32_t w = 0; w < 200u; w++) {
        uint8_t m_a = (uint8_t)((w & 1u) ? 0xFFu : 0x00u);
        uint8_t m_b = (uint8_t)((w & 1u) ? 0x00u : 0xFFu);
        work[0]   = (uint8_t)(secret[0] ^ m_b);
        work[255] = (uint8_t)(secret[255] ^ m_a);
        sink += (uint64_t)(use_ct ? av_ct_eq(secret, work, 256u)
                                  : av_leaky_early_cmp_control(secret, work, 256u));
    }

    uint64_t *bins[2] = { tb, ta };
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (uint32_t i = 0; i < samples_per_class; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uint8_t a_first = (uint8_t)(rng & 1ULL);
        for (uint8_t pass = 0; pass < 2u; pass++) {
            uint8_t is_a = (uint8_t)(a_first ^ pass);
            uint8_t m_a = (uint8_t)(0u - is_a);
            uint8_t m_b = (uint8_t)(~m_a);
            work[0]   = (uint8_t)(secret[0] ^ m_b);
            work[255] = (uint8_t)(secret[255] ^ m_a);
#if defined(__x86_64__)
            __asm__ __volatile__("mfence\n\tlfence" : : : "memory");
#else
            av_spec_barrier();
#endif
            uint64_t c0 = av_rdtscp_cycles();
            bool res = use_ct ? av_ct_eq(secret, work, 256u)
                              : av_leaky_early_cmp_control(secret, work, 256u);
            uint64_t c1 = av_rdtscp_cycles();
            sink += (uint64_t)res;
            bins[is_a][i] = c1 - c0;
        }
    }
    (void)sink;

    AvDudectResult res = av_dudect_compute(ta, tb, samples_per_class);
    free(ta);
    free(tb);
    return res;
}

AV_API AvDudectResult av_dudect_audit_ct(uint32_t samples_per_class) {
    return av_dudect_run_cmp_harness(true, samples_per_class);
}

AV_API AvDudectResult av_dudect_audit_leaky_control(uint32_t samples_per_class) {
    return av_dudect_run_cmp_harness(false, samples_per_class);
}

AV_API AvDudectResult av_dudect_audit_receipt(const AvVisor *v, const AvReceipt *r,
                                              const uint8_t *code, uint32_t code_len,
                                              uint32_t samples_per_class) {
    AvDudectResult empty;
    memset(&empty, 0, sizeof(empty));
    if (!v || !r || !code || code_len == 0u) return empty;
    if (samples_per_class < 50u) samples_per_class = 50u;
    if (samples_per_class > 2000u) samples_per_class = 2000u;

    uint64_t *ta = (uint64_t *)calloc(samples_per_class, sizeof(uint64_t));
    uint64_t *tb = (uint64_t *)calloc(samples_per_class, sizeof(uint64_t));
    if (!ta || !tb) { free(ta); free(tb); return empty; }

    __attribute__((aligned(64))) AvReceipt work_r = *r;
    work_r.signature[63] &= 0x0Fu;
    uint8_t base32 = work_r.signature[32];
    uint8_t base62 = work_r.signature[62];

    volatile int sink = 0;
    for (uint32_t w = 0; w < 8u; w++) {
        uint8_t m_a = (uint8_t)((w & 1u) ? 0x01u : 0x00u);
        uint8_t m_b = (uint8_t)((w & 1u) ? 0x00u : 0x01u);
        work_r.signature[32] = (uint8_t)(base32 ^ m_a);
        work_r.signature[62] = (uint8_t)(base62 ^ m_b);
        sink += (int)av_receipt_verify(v, &work_r, code, code_len);
    }
    uint64_t *bins[2] = { tb, ta };
    uint64_t rng = 0xD1B54A32D192ED03ULL;
    for (uint32_t i = 0; i < samples_per_class; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uint8_t a_first = (uint8_t)(rng & 1ULL);
        for (uint8_t pass = 0; pass < 2u; pass++) {
            uint8_t is_a = (uint8_t)(a_first ^ pass);
            uint8_t m_a = is_a;
            uint8_t m_b = (uint8_t)(1u - is_a);
            work_r.signature[32] = (uint8_t)(base32 ^ m_a);
            work_r.signature[62] = (uint8_t)(base62 ^ m_b);
#if defined(__x86_64__)
            __asm__ __volatile__("mfence\n\tlfence" : : : "memory");
#else
            av_spec_barrier();
#endif
            uint64_t c0 = av_rdtscp_cycles();
            AvStatus st = av_receipt_verify(v, &work_r, code, code_len);
            uint64_t c1 = av_rdtscp_cycles();
            sink += (int)st;
            bins[is_a][i] = c1 - c0;
        }
    }
    (void)sink;

    AvDudectResult res = av_dudect_compute(ta, tb, samples_per_class);
    free(ta);
    free(tb);
    return res;
}

/* SEC-46: Secret-key Ed25519 signing constant-time Dudect audit.
 * Compares ns_ed25519_sign() execution timing across two secret key classes:
 *   Class A: fixed all-zero (minimum Hamming weight) 32-byte seed
 *   Class B: visor's live OS-CSPRNG random 32-byte seed (or fixed high-Hamming seed if v==NULL)
 * Uses constant-address masked in-place selection and randomized pair ordering.
 */
AV_API AvDudectResult av_dudect_audit_ed25519_sign(const AvVisor *v, uint32_t samples_per_class) {
    AvDudectResult empty;
    memset(&empty, 0, sizeof(empty));
    if (samples_per_class < 50u) samples_per_class = 50u;
    if (samples_per_class > 2000u) samples_per_class = 2000u;

    uint64_t *ta = (uint64_t *)calloc(samples_per_class, sizeof(uint64_t));
    uint64_t *tb = (uint64_t *)calloc(samples_per_class, sizeof(uint64_t));
    if (!ta || !tb) { free(ta); free(tb); return empty; }

    __attribute__((aligned(64))) uint8_t seed_a[32];
    __attribute__((aligned(64))) uint8_t pk_a[32];
    __attribute__((aligned(64))) uint8_t seed_b[32];
    __attribute__((aligned(64))) uint8_t pk_b[32];
    __attribute__((aligned(64))) uint8_t work_seed[32];
    __attribute__((aligned(64))) uint8_t work_pk[32];
    __attribute__((aligned(64))) uint8_t msg[AV_RECEIPT_MSG_LEN];
    __attribute__((aligned(64))) uint8_t sig[64];

    memset(seed_a, 0x00, sizeof(seed_a));
    ns_ed25519_publickey(seed_a, pk_a);
    if (v) {
        memcpy(seed_b, v->ed25519_seed, 32u);
        memcpy(pk_b, v->ed25519_pk, 32u);
    } else {
        for (uint32_t i = 0; i < 32u; i++) seed_b[i] = (uint8_t)(0xFFu ^ (i * 19u));
        ns_ed25519_publickey(seed_b, pk_b);
    }
    for (uint32_t i = 0; i < AV_RECEIPT_MSG_LEN; i++) msg[i] = (uint8_t)(0xA5u ^ (i * 7u));

    volatile uint64_t sink = 0ULL;
    for (uint32_t w = 0; w < 12u; w++) {
        uint8_t is_a = (uint8_t)(w & 1u);
        uint8_t ma = (uint8_t)(0u - is_a);
        uint8_t mb = (uint8_t)(~ma);
        for (uint32_t k = 0; k < 32u; k++) {
            work_seed[k] = (uint8_t)((seed_a[k] & ma) | (seed_b[k] & mb));
            work_pk[k]   = (uint8_t)((pk_a[k] & ma) | (pk_b[k] & mb));
        }
        ns_ed25519_sign(msg, sizeof(msg), work_seed, work_pk, sig);
        sink += sig[0] ^ sig[63];
    }

    uint64_t *bins[2] = { tb, ta };
    uint64_t rng = 0x517CC1B727220A95ULL;
    for (uint32_t i = 0; i < samples_per_class; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uint8_t a_first = (uint8_t)(rng & 1ULL);
        for (uint8_t pass = 0; pass < 2u; pass++) {
            uint8_t is_a = (uint8_t)(a_first ^ pass);
            uint8_t ma = (uint8_t)(0u - is_a);
            uint8_t mb = (uint8_t)(~ma);
            for (uint32_t k = 0; k < 32u; k++) {
                work_seed[k] = (uint8_t)((seed_a[k] & ma) | (seed_b[k] & mb));
                work_pk[k]   = (uint8_t)((pk_a[k] & ma) | (pk_b[k] & mb));
            }
#if defined(__x86_64__)
            __asm__ __volatile__("mfence\n\tlfence" : : : "memory");
#else
            av_spec_barrier();
#endif
            uint64_t c0 = av_rdtscp_cycles();
            ns_ed25519_sign(msg, sizeof(msg), work_seed, work_pk, sig);
            uint64_t c1 = av_rdtscp_cycles();
            sink += sig[0] ^ sig[63];
            bins[is_a][i] = c1 - c0;
        }
    }
    (void)sink;

    av_secure_zero(seed_a, sizeof(seed_a));
    av_secure_zero(seed_b, sizeof(seed_b));
    av_secure_zero(work_seed, sizeof(work_seed));

    AvDudectResult res = av_dudect_compute(ta, tb, samples_per_class);
    free(ta);
    free(tb);
    return res;
}

/* =========================================================================
 * Live OS Memory Footprint & Residency Audit (/proc/self/status)
 * ========================================================================= */
AV_API AvMemoryAudit av_audit_memory_footprint(void) {
    AvMemoryAudit a;
    memset(&a, 0, sizeof(a));
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return a;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long val = 0;
        if (sscanf(line, "VmRSS: %llu kB", &val) == 1)       a.vm_rss_kib = val;
        else if (sscanf(line, "VmHWM: %llu kB", &val) == 1)  a.vm_hwm_kib = val;
        else if (sscanf(line, "VmSize: %llu kB", &val) == 1) a.vm_size_kib = val;
        else if (sscanf(line, "VmData: %llu kB", &val) == 1) a.vm_data_kib = val;
        else if (sscanf(line, "VmStk: %llu kB", &val) == 1)  a.vm_stk_kib = val;
        else if (sscanf(line, "Threads: %llu", &val) == 1)   a.threads = (uint32_t)val;
    }
    fclose(fp);
    a.ok = (a.vm_rss_kib > 0);
    return a;
}
