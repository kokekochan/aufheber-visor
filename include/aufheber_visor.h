/* aufheber_visor.h — AUFHEBER-VISOR v4.1.0
 * Hardened Zero-Trap Capability Hypervisor & Low-Overhead Isolation Runtime
 *
 * Integrates verified, self-contained C11 components:
 *   1. Alkahest Seal (alkahest_seal.c): Seal-Before-Verify memfd + F_SEAL_FUTURE_WRITE|EXEC + mseal(2) + MDWE + CPUID
 *   2. Stella v5 Verifier (stella_v5_verifier.c): Reentrant zero-static-state x86-64 SFI verifier (incl. Pass-5 ASLR pointer non-disclosure)
 *   3. Freestanding Crypto (sol_crypto_ed25519_v5.c): Zero-OpenSSL FIPS 180-4 SHA-256 + RFC 8032 Ed25519 (small-order rejection)
 *   4. Guard-Paged Atomic Memory Vouchers: [PROT_NONE][payload][PROT_NONE] + atomic pin-drain + per-tenant PKU + MADV_DONTNEED
 *   5. DAD Atomic RW-Seqlock: Clickless unimodular live capability swap with verified bridge handoff & failure rollback
 *   6. Tier-0 Fault Circuit Breaker + Cryptographic SHA-256 Audit Chain: Saturating blast-radius fuse + tamper-evident log
 *   7. Multi-Tier Hardware Isolation (Spectre-v1 nospec mask, TIER2 isolated MMU fault probe, TIER3 per-tenant HW PKU WRPKRU)
 *   8. Zero-Trap Capability SQE/CQE Batch Ring + Fused VFS pread_path + O(1) Hashed Receipt Cache
 *   9. Constant-Time Timing Auditor: RDTSCP Dudect Welch t-test (av_ct_eq, receipt verify, and secret-key Ed25519 sign)
 */
#ifndef AUFHEBER_VISOR_H
#define AUFHEBER_VISOR_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "alkahest_seal.h"
#include "stella_v5_verifier.h"

#if defined(__GNUC__) || defined(__clang__)
#  define AV_API __attribute__((visibility("default")))
#else
#  define AV_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define AV_VERSION_MAJOR      4u
#define AV_VERSION_MINOR      1u
#define AV_VERSION_PATCH      0u

#define AV_MAX_TENANTS        16u
#define AV_MAX_VOUCHERS       64u
#define AV_MAX_CAPS           16u
#define AV_MAX_BRIDGES        16u
#define AV_MAX_PIPES          16u
#define AV_MAX_VFS_FILES      16u
#define AV_MAX_RECEIPTS       32u
#define AV_RECEIPT_BUCKETS    128u  /* Power of two for O(1) open-addressed lookup */
#define AV_RECEIPT_BUCKET_MASK (AV_RECEIPT_BUCKETS - 1u)
#define AV_BATCH_MAX          256u
#define AV_AUDIT_LOG_CAP      256u
#define AV_PIPE_CAPACITY      4096u  /* Power of two for mask wrap */
#define AV_PIPE_MASK          (AV_PIPE_CAPACITY - 1u)
#define AV_VFS_FILE_CAP       4096u
#define AV_VFS_PATH_MAX       64u
#define AV_MAX_FUEL_BUDGET    10000000LL

#define AV_BRIDGE_NONE               0xFFFFFFFFu
#define AV_PKRU_RESTORE_SAVED        0xFFFFFFFFu
#define AV_SWAP_FLAG_NONE            0u
#define AV_SWAP_FLAG_ALLOW_UNBRIDGED (1u << 0) /* Explicit opt-in for negative/glitch tests only */

/* Monotone capability rights bitmask */
#define AV_RIGHT_READ         (1ULL << 0)
#define AV_RIGHT_WRITE        (1ULL << 1)
#define AV_RIGHT_EXEC         (1ULL << 2)
#define AV_RIGHT_PIPE         (1ULL << 3)
#define AV_RIGHT_VFS          (1ULL << 4)
#define AV_RIGHT_CLOCK        (1ULL << 5)
#define AV_RIGHT_PROMOTE      (1ULL << 6)
#define AV_RIGHT_ALL_SANDBOX  (AV_RIGHT_READ | AV_RIGHT_WRITE | AV_RIGHT_EXEC | \
                               AV_RIGHT_PIPE | AV_RIGHT_VFS | AV_RIGHT_CLOCK)

typedef enum {
    AV_OK                     = 0,
    AV_OK_WARM_RECEIPT        = 1,
    AV_ERR_INVALID_ARG        = -1,
    AV_ERR_CAPACITY           = -2,
    AV_ERR_STELLA_REJECT      = -3,
    AV_ERR_SEAL_FAIL          = -4,
    AV_ERR_OOB                = -5,
    AV_ERR_RIGHTS             = -6,
    AV_ERR_STALE_GEN          = -7,
    AV_ERR_TENANT_MISMATCH    = -8,
    AV_ERR_RECEIPT_INVALID    = -9,
    AV_ERR_QUARANTINED        = -10,
    AV_ERR_PIPE_FULL          = -11,
    AV_ERR_PIPE_EMPTY         = -12,
    AV_ERR_VFS_NOT_FOUND      = -13,
    AV_ERR_ALLOC              = -14,
    AV_ERR_CRYPTO_SELFTEST    = -15,
    AV_ERR_FUEL_EXHAUSTED     = -16,
    AV_ERR_ENTROPY_FAIL       = -17,
    AV_ERR_BRIDGE_REQUIRED    = -18,
    AV_ERR_OVERFLOW           = -19,
    AV_ERR_AUDIT_TAMPERED     = -20,
    AV_ERR_ALREADY_EXISTS     = -21,
    AV_ERR_CONTRACT_MISMATCH  = -22,
    AV_ERR_BRIDGE_FAILED      = -23
} AvStatus;

/* Multi-tier isolation hierarchy */
typedef enum {
    AV_ISO_TIER0_SFI_SEAL       = 0,
    AV_ISO_TIER1_SPECTRE_NOSPEC = 1,
    AV_ISO_TIER2_MMU_MPROTECT   = 2,
    AV_ISO_TIER3_HW_PKU_WRPKRU  = 3
} AvIsoTier;

/* Hardware CPUID + PKU + Crypto ISA capability probe */
typedef struct {
    bool     cpuid_pku;
    bool     cpuid_ospke;
    bool     cpuid_sha_ni;
    bool     cpuid_avx2;
    bool     cpuid_rdtscp;
    bool     pkey_alloc_ok;
    int32_t  probe_errno;
    bool     hw_pku_available;
    AvIsoTier highest_active_tier;
    char     status_tag[64];
} AvHwIsoProbe;

/* Spectre-v1 branchless unsigned index clamp (Linux kernel array_index_nospec pattern):
 *   Returns idx if idx < limit, else 0, via true CF->SBB data dependency so speculative
 *   loads cannot escape array bounds [0, limit-1] even under branch misprediction.
 */
static inline uint32_t av_nospec_index(uint32_t idx, uint32_t limit) {
    uint32_t mask = 0u;
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__(
        "cmp %2, %1\n\t"
        "sbb %0, %0"
        : "=&r"(mask)
        : "r"(idx), "r"(limit)
        : "cc"
    );
#else
    mask = (idx < limit) ? ~0u : 0u;
    __asm__ __volatile__("" : "+r"(mask) : : "memory");
#endif
    return idx & mask;
}

static inline void av_spec_barrier(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("lfence" ::: "memory");
#else
    atomic_thread_fence(memory_order_seq_cst);
#endif
}

/* 64-bit Generation-Tagged Capability Memory Voucher Handle:
 *   [tenant_id:8 | voucher_id:8 | generation:16 | offset:32]
 */
typedef uint64_t AvVoucherHandle;

static inline AvVoucherHandle av_make_handle(uint8_t tenant_id, uint8_t vid,
                                             uint16_t gen, uint32_t off) {
    return ((uint64_t)tenant_id << 56) |
           ((uint64_t)vid << 48) |
           ((uint64_t)gen << 32) |
           (uint64_t)off;
}
static inline uint8_t  av_handle_tenant(AvVoucherHandle h) { return (uint8_t)(h >> 56); }
static inline uint8_t  av_handle_vid(AvVoucherHandle h)    { return (uint8_t)((h >> 48) & 0xFFu); }
static inline uint16_t av_handle_gen(AvVoucherHandle h)    { return (uint16_t)((h >> 32) & 0xFFFFu); }
static inline uint32_t av_handle_off(AvVoucherHandle h)    { return (uint32_t)(h & 0xFFFFFFFFu); }

/* Overflow-safe offset addition (blocks carry into generation/tenant bits 32..63) */
static inline bool av_handle_add_offset(AvVoucherHandle h, uint32_t delta,
                                        AvVoucherHandle *out_h) {
    if (!out_h) return false;
    uint32_t cur_off = av_handle_off(h);
    if (delta > UINT32_MAX - cur_off) return false;
    *out_h = (h & 0xFFFFFFFF00000000ULL) | (uint64_t)(cur_off + delta);
    return true;
}

/* Dissolved zero-trap capability-pure syscall numbers (NO raw host pointers)
 *   AV_SYS_GETPID         : () -> virtual_pid
 *   AV_SYS_CLOCK_FAST     : () -> monotonic_ns
 *   AV_SYS_PIPE_WRITE     : (a0=pipe_id, a1=src_vh, a2=nbytes) -> bytes_written
 *   AV_SYS_PIPE_READ      : (a0=pipe_id, a1=dst_vh, a2=nbytes) -> bytes_read
 *   AV_SYS_VFS_OPEN       : (a0=path_vh, a1=path_len) -> fd
 *   AV_SYS_VFS_READ       : (a0=fd, a1=dst_vh, a2=nbytes, a3=file_off) -> bytes_read
 *   AV_SYS_VFS_WRITE      : (a0=fd, a1=src_vh, a2=nbytes, a3=file_off) -> bytes_written
 *   AV_SYS_VFS_STAT       : (a0=fd) -> file_size_bytes
 *   AV_SYS_EXEC_CAP       : (a0=cap_id, a1=fuel_budget [1..AV_MAX_FUEL_BUDGET]) -> kernel_ret
 *   AV_SYS_VFS_PREAD_PATH : (a0=path_vh, a1=path_len, a2=dst_vh, a3=nbytes) -> bytes_read
 *   AV_SYS_EXEC_CAP_BATCH : (a0=cap_id, a1=fuel_budget, a2=iterations [1..4096], fuel*iters<=AV_MAX_FUEL_BUDGET)
 */
typedef enum {
    AV_SYS_GETPID         = 0,
    AV_SYS_CLOCK_FAST     = 1,
    AV_SYS_PIPE_WRITE     = 2,
    AV_SYS_PIPE_READ      = 3,
    AV_SYS_VFS_OPEN       = 4,
    AV_SYS_VFS_READ       = 5,
    AV_SYS_VFS_WRITE      = 6,
    AV_SYS_VFS_STAT       = 7,
    AV_SYS_EXEC_CAP       = 8,
    AV_SYS_VFS_PREAD_PATH = 9,
    AV_SYS_EXEC_CAP_BATCH = 10
} AvSyscallNum;

/* Zero-Trap Capability Ring Submission / Completion Queue Entries */
typedef struct {
    AvSyscallNum sysno;
    uint32_t     flags;
    uint64_t     a0;
    uint64_t     a1;
    uint64_t     a2;
    uint64_t     a3;
} AvSqe;

typedef struct {
    AvStatus status;
    int64_t  ret;
} AvCqe;

/* Guard-paged memory voucher ([PROT_NONE][payload][PROT_NONE]) with atomic meta & pin drain
 *   meta bit layout:
 *     bit  0     : active
 *     bit  1     : kernel_only
 *     bit  2     : draining (slot reclamation in progress; blocks reuse & new pins)
 *     bits 8..15 : tenant_id
 *     bits 16..31: generation
 */
typedef struct {
    _Atomic uint64_t meta;
    _Atomic uint64_t rights;
    _Atomic uint32_t active_ops;
    uint8_t          voucher_id;
    void            *alloc_base;
    size_t           alloc_len;
    uint8_t         *payload;
    uint32_t         payload_len;
    char             label[32];
} AvVoucher;

/* Visor-private cache-line-separated pipe metadata (thread-safe MPMC, zero contention on SPSC) */
typedef struct __attribute__((aligned(64))) {
    _Atomic uint64_t head;
    _Atomic uint32_t prod_lock;
    uint8_t          _pad0[52];
    _Atomic uint64_t tail;
    _Atomic uint32_t cons_lock;
    uint8_t          _pad1[52];
    bool             active;
    uint8_t          tenant_id;
    uint16_t         generation;
    AvVoucherHandle  ring_voucher; /* kernel_only guard-paged ring of AV_PIPE_CAPACITY bytes */
    uint8_t         *ring_ptr;     /* cached validated payload ptr (verified against ring_voucher gen) */
    char             label[32];
} AvPipeMeta;

/* Capability-scoped zero-copy VFS entry with precomputed FNV-1a path hash */
typedef struct {
    bool             active;
    uint8_t          tenant_id;
    uint16_t         path_len;
    uint64_t         path_hash;
    char             path[AV_VFS_PATH_MAX];
    AvVoucherHandle  backing_voucher; /* kernel_only guard-paged file buffer */
    uint8_t         *backing_ptr;     /* cached validated payload ptr */
    _Atomic uint32_t size_bytes;
    _Atomic uint32_t io_lock;
    _Atomic uint64_t mtime_ns;
} AvVfsFile;

/* Cryptographic Ed25519 Signed Verification Receipt */
typedef struct {
    uint8_t  valid;  /* 1 = valid, 0 = invalid (uint8_t avoids _Bool UB on deserialized buffers) */
    uint8_t  tenant_id;
    uint8_t  code_sha256[32];
    uint8_t  contract_sha256[32];
    uint64_t cfg_topology_hash;
    int32_t  seals_verified;
    uint32_t code_len;
    uint8_t  issuer_pk[32];
    uint8_t  signature[64];
} AvReceipt;

/* 64-byte cache-line-aligned capability slot with atomic RW/quiescent lock */
typedef struct __attribute__((aligned(64))) {
    uint32_t         cap_id;           /* +0  */
    _Atomic uint32_t generation;       /* +4  */
    _Atomic uint64_t rw_state;         /* +8  */
    _Atomic uint64_t rights_mask;      /* +16 */
    _Atomic(void *)  entry_rx;         /* +24 */
    SolV5CapEnv     *state_env;        /* +32 */
    _Atomic uint32_t active_build_idx; /* +40 */
    uint8_t          tenant_id;        /* +44 */
    _Atomic uint8_t  in_use;           /* +45 */
    _Atomic uint8_t  is_stateful;      /* +46 */
    uint8_t          _pad0;            /* +47 */
    _Atomic uint64_t invocations;      /* +48 */
    _Atomic uint64_t swaps;            /* +56 */
} AvCapSlot;

_Static_assert(sizeof(AvCapSlot) == 64, "AvCapSlot must fit one 64B cache line");

typedef struct {
    bool                 valid;
    uint8_t              tenant_id;
    uint8_t              is_stateful;
    StellaV5Contract     contract;
    AlkahestSealedCode   sealed;
    StellaV5VerifyResult vres;
    AvReceipt            receipt;
    char                 label[32];
} AvAdmittedBuild;

typedef struct {
    bool                 valid;
    uint8_t              tenant_id;
    StellaV5Contract     contract;
    AlkahestSealedCode   sealed;
    StellaV5VerifyResult vres;
    AvReceipt            receipt;
    char                 label[32];
} AvAdmittedBridge;

/* Tier-0 Atomic Non-Oracle Blast-Radius Fault Circuit Breaker */
typedef struct {
    uint32_t         b_max_faults;
    _Atomic uint32_t fault_count;
    _Atomic uint32_t syscall_escape_blocks;
    _Atomic uint32_t oob_blocks;
    _Atomic uint32_t stale_gen_blocks;
    _Atomic uint32_t cross_tenant_blocks;
    _Atomic uint32_t fuel_traps;
    _Atomic bool     tripped;
} AvFaultFuse;

/* Tamper-evident cryptographic audit event (SHA-256 hash chain) */
typedef enum {
    AV_AUDIT_CAP_ADMIT    = 1,
    AV_AUDIT_BRIDGE_ADMIT = 2,
    AV_AUDIT_DAD_SWAP     = 3,
    AV_AUDIT_QUARANTINE   = 4
} AvAuditEventKind;

typedef struct {
    uint64_t seq;
    uint32_t kind;
    uint8_t  tenant_id;
    uint32_t target_id;
    uint8_t  detail_sha256[32];
    uint8_t  chain_sha256[32];
} AvAuditEvent;

/* Isolated tenant descriptor (cache-line aligned to prevent cross-tenant false sharing) */
typedef struct __attribute__((aligned(64))) {
    bool             active;
    uint8_t          tenant_id;
    int32_t          pku_key; /* Linux MPK pkey [1..15] when HW PKU active, else -1 */
    uint32_t         virtual_pid;
    _Atomic uint64_t rights_mask;
    AvFaultFuse      fuse;
    _Atomic uint64_t dissolved_syscalls;
    char             name[32];
} AvTenant;

/* SEC-41: Safe pinned memory voucher lease token (blocks concurrent munmap UAF) */
typedef struct {
    uint8_t  active;
    uint8_t  tenant_id;
    uint8_t  voucher_id;
    uint8_t  _pad0;
    uint16_t generation;
    uint16_t _pad1;
} AvVoucherPin;

/* Live OS Memory Footprint & Residency Audit Record (/proc/self/status) */
typedef struct {
    uint64_t vm_rss_kib;
    uint64_t vm_hwm_kib;
    uint64_t vm_size_kib;
    uint64_t vm_data_kib;
    uint64_t vm_stk_kib;
    uint32_t threads;
    bool     ok;
} AvMemoryAudit;

/* Dudect Welch t-Test Constant-Time Timing Audit Record */
typedef struct {
    uint32_t samples_per_class;
    uint32_t cropped_per_class;
    double   mean_class_a_cycles;
    double   mean_class_b_cycles;
    double   sd_class_a_cycles;
    double   sd_class_b_cycles;
    double   welch_t;
    double   abs_welch_t;
    double   cohens_d;
    bool     leak_detected;  /* true iff |t| > 4.5 (standard Dudect threshold) */
} AvDudectResult;

/* Top-level AUFHEBER-VISOR v4.1 instance */
typedef struct {
    pthread_mutex_t       ctrl_lock;
    bool                  ctrl_lock_inited;
    AlkahestKernelPosture posture;
    AvHwIsoProbe          hw_iso;
    bool                  strict_baremetal;
    bool                  crypto_selftest_ok;
    uint8_t               ed25519_seed[32];
    uint8_t               ed25519_pk[32];
    _Atomic uint32_t      pku_active_keys_mask; /* Bit k set iff an active tenant owns pkey k */
    _Atomic uint64_t      mseal_vmas_retained;  /* Sealed RX VMAs intentionally kept by mseal(2) */
    AvTenant              tenants[AV_MAX_TENANTS];
    AvVoucher             vouchers[AV_MAX_VOUCHERS];
    AvCapSlot             caps[AV_MAX_CAPS];
    AvAdmittedBuild       builds[AV_MAX_CAPS][2];   /* Dual realization A/B per cap */
    AvAdmittedBridge      bridges[AV_MAX_BRIDGES];  /* Visor-admitted RX tau bridges */
    AvPipeMeta            pipes[AV_MAX_PIPES];      /* Visor-private pipe metadata */
    AvVfsFile             vfs[AV_MAX_VFS_FILES];
    AvReceipt             receipt_cache[AV_MAX_RECEIPTS];
    int16_t               receipt_buckets[AV_RECEIPT_BUCKETS]; /* O(1) hash index -> slot or -1 */
    uint32_t              n_receipts;
    uint32_t              receipt_cursor;
    /* Tamper-evident SHA-256 audit chain (linear log up to AV_AUDIT_LOG_CAP + overflow counter) */
    AvAuditEvent          audit_log[AV_AUDIT_LOG_CAP];
    uint32_t              audit_count;
    uint64_t              audit_total_events;
    _Atomic uint64_t      audit_dropped;
    uint8_t               audit_head_sha256[32];
    _Atomic uint64_t      total_cold_admissions;
    _Atomic uint64_t      total_warm_receipt_hits;
    _Atomic uint64_t      total_security_blocks;
    _Atomic uint64_t      total_batch_dispatches;
} AvVisor;

/* Lifecycle */
AV_API AvStatus     av_visor_init(AvVisor *v, bool strict_baremetal);
AV_API void         av_visor_destroy(AvVisor *v);
AV_API uint32_t     av_visor_abi_version(void);

/* Hardware isolation & TIER2/TIER3 self-verification */
AV_API AvHwIsoProbe av_probe_hw_isolation(void);
AV_API bool         av_verify_tier2_mmu_fault(AvVisor *v, uint8_t tenant_id);
AV_API bool         av_verify_tier3_pku_fault(AvVisor *v, uint8_t tenant_a, uint8_t tenant_b);
AV_API uint64_t     av_pku_wrpkru_gate(uint64_t (*fn)(uint64_t), uint64_t arg,
                                       uint32_t tenant_pkru_mask, uint32_t host_pkru_restore);

/* Tenant management & Tier-0 fault circuit breaker */
AV_API AvStatus av_tenant_create(AvVisor *v, const char *name, uint64_t rights_mask,
                                 uint32_t fuse_b_max, uint8_t *out_tenant_id);
AV_API AvStatus av_tenant_quarantine(AvVisor *v, uint8_t tenant_id);

/* Guard-paged Atomic Memory Vouchers */
AV_API AvStatus av_voucher_alloc(AvVisor *v, uint8_t tenant_id, const char *label,
                                 uint32_t len, uint64_t rights, AvVoucherHandle *out_handle);
AV_API AvStatus av_voucher_revoke(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle,
                                  uint16_t *out_new_gen);
AV_API AvStatus av_voucher_free(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle);
AV_API AvStatus av_voucher_read(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle,
                                void *dst, uint32_t nbytes);
AV_API AvStatus av_voucher_write(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle,
                                 const void *src, uint32_t nbytes);
AV_API AvStatus av_voucher_pin(AvVisor *v, uint8_t caller_tenant, AvVoucherHandle handle,
                               uint32_t nbytes, uint64_t req_rights,
                               void **out_ptr, AvVoucherPin *out_pin);
AV_API AvStatus av_voucher_unpin_handle(AvVisor *v, AvVoucherPin *pin);

/* Seal-Before-Verify Stella v5 Admission + Visor Bridges + Ed25519 Verification Receipts */
AV_API void        av_stella_default_contract(StellaV5Contract *out_ct);
AV_API const char *av_stella_error_name(StellaV5Error err);
AV_API AvStatus    av_cap_admit_build(AvVisor *v, uint8_t tenant_id, uint32_t cap_id,
                                      uint32_t build_idx, const char *label,
                                      const uint8_t *code, uint32_t code_len,
                                      const StellaV5Contract *contract,
                                      SolV5CapEnv *state_env,
                                      StellaV5VerifyResult *out_vres,
                                      AvReceipt *out_receipt);
AV_API AvStatus    av_bridge_admit(AvVisor *v, uint8_t tenant_id, uint32_t bridge_id,
                                   const char *label,
                                   const uint8_t *code, uint32_t code_len,
                                   const StellaV5Contract *contract,
                                   StellaV5VerifyResult *out_vres,
                                   AvReceipt *out_receipt);
AV_API AvStatus    av_receipt_verify(const AvVisor *v, const AvReceipt *r,
                                     const uint8_t *code, uint32_t code_len);

/* DAD Clickless Unimodular Live Service Swap */
AV_API AvStatus    av_cap_live_swap_dad(AvVisor *v, uint8_t caller_tenant, uint32_t cap_id,
                                        uint32_t target_build_idx,
                                        uint32_t bridge_id,
                                        uint32_t swap_flags,
                                        uint64_t *out_swap_ns);

/* Zero-Trap Capability-Pure Dissolved Syscall Gate (Single + SQE/CQE Batch Ring) */
AV_API AvStatus    av_syscall_dispatch(AvVisor *v, uint8_t caller_tenant, AvSyscallNum sysno,
                                       uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                       int64_t *out_ret);
AV_API AvStatus    av_syscall_batch(AvVisor *v, uint8_t caller_tenant,
                                    const AvSqe *sqes, AvCqe *cqes,
                                    uint32_t count, uint32_t *out_completed);

/* Zero-Copy Visor-Private Pipe & Capability VFS helpers */
AV_API AvStatus    av_pipe_create(AvVisor *v, uint8_t tenant_id, const char *label,
                                  uint32_t *out_pipe_id);
AV_API AvStatus    av_vfs_create_file(AvVisor *v, uint8_t tenant_id, const char *path,
                                      const void *initial_data, uint32_t len, uint32_t *out_fd);

/* Tamper-Evident Audit Chain Verification */
AV_API AvStatus    av_audit_chain_verify(const AvVisor *v, uint32_t *out_events,
                                         uint8_t out_head[32]);

/* Dudect RDTSCP Welch t-Test Constant-Time Timing Auditors */
AV_API AvDudectResult av_dudect_audit_ct(uint32_t samples_per_class);
AV_API AvDudectResult av_dudect_audit_leaky_control(uint32_t samples_per_class);
AV_API AvDudectResult av_dudect_audit_receipt(const AvVisor *v, const AvReceipt *r,
                                              const uint8_t *code, uint32_t code_len,
                                              uint32_t samples_per_class);
AV_API AvDudectResult av_dudect_audit_ed25519_sign(const AvVisor *v, uint32_t samples_per_class);

/* Live OS Memory Footprint & Residency Audit */
AV_API AvMemoryAudit  av_audit_memory_footprint(void);

/* High-resolution monotonic clock helper */
AV_API uint64_t       av_now_ns(void);

#ifdef __cplusplus
}
#endif

#endif /* AUFHEBER_VISOR_H */
