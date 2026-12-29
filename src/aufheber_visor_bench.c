/* aufheber_visor_bench.c — AUFHEBER-VISOR v4.1.0
 * Hardened Verification, Constant-Time Timing Audit, Concurrency & Microbenchmark Suite
 *
 * Compiles cleanly with: gcc -std=c11 -O3 -Wall -Wextra -Werror -Wformat=2 -Wshadow
 * Executes:
 *   1. 56-Vector Adversarial Security & Concurrency Regression Suite (RT-01..RT-56)
 *   2. Constant-Time Timing Audit: RDTSCP Dudect Welch t-test (Leaky Control vs av_ct_eq vs Ed25519 Verify & Secret-Key Sign)
 *   3. DAD Clickless Unimodular Live Swaps (10,000 sequential + 100/100 glitch control)
 *   4. 4-Thread Concurrent Contention Stress (3 exec workers + 1 live swapper = 150,000 ops, 0 drift)
 *   5. Picosecond-Precision Head-to-Head Microbenchmarks (Single + SQE/CQE Batch Ring + Fused VFS)
 *   6. Live /proc/self/status Memory Footprint & Residency Audit
 */
#define _GNU_SOURCE
#include "aufheber_visor.h"
#include "crypto_ed25519.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

/* =========================================================================
 * Verified x86-64 Guest Machine-Code Stubs (Zero Compiler on Hot Path)
 * ========================================================================= */
static const uint8_t STUB_SVC_BUILD_A[] = {
    0x4c, 0x8b, 0x9f, 0xa0, 0x00, 0x00, 0x00,
    0x45, 0x31, 0xd2,
    0x49, 0x83, 0xe2, 0x00,
    0xbe, 0x01, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xe6, 0x01,
    0x4b, 0x8b, 0x04, 0xd3,
    0x49, 0x8b, 0x0c, 0xf3,
    0x48, 0x8b, 0x57, 0x30,
    0x48, 0x01, 0xc8,
    0x48, 0x01, 0xd0,
    0x48, 0x01, 0xd1,
    0x4b, 0x89, 0x04, 0xd3,
    0x49, 0x89, 0x0c, 0xf3,
    0x48, 0x01, 0xc8,
    0x48, 0x89, 0x47, 0x08,
    0xc3
};

static const uint8_t STUB_SVC_BUILD_B[] = {
    0x4c, 0x8b, 0x9f, 0xa0, 0x00, 0x00, 0x00,
    0x45, 0x31, 0xd2,
    0x49, 0x83, 0xe2, 0x00,
    0xbe, 0x01, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xe6, 0x01,
    0x4f, 0x8b, 0x04, 0xd3,
    0x4d, 0x8b, 0x0c, 0xf3,
    0x48, 0x8b, 0x57, 0x30,
    0x48, 0x89, 0xd0,
    0x48, 0x01, 0xd0,
    0x4c, 0x01, 0xc8,
    0x48, 0x89, 0xc1,
    0x4c, 0x01, 0xc9,
    0x4c, 0x29, 0xc1,
    0x48, 0x01, 0xd1,
    0x4b, 0x89, 0x04, 0xd3,
    0x49, 0x89, 0x0c, 0xf3,
    0x48, 0x89, 0x47, 0x08,
    0xc3
};

static const uint8_t STUB_TAU_AB[] = {
    0x4c, 0x8b, 0x9f, 0xa0, 0x00, 0x00, 0x00,
    0x45, 0x31, 0xd2,
    0x49, 0x83, 0xe2, 0x00,
    0xbe, 0x01, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xe6, 0x01,
    0x4b, 0x8b, 0x04, 0xd3,
    0x49, 0x8b, 0x0c, 0xf3,
    0x48, 0x01, 0xc8,
    0x48, 0x89, 0xc2,
    0x48, 0x01, 0xca,
    0x4b, 0x89, 0x04, 0xd3,
    0x49, 0x89, 0x14, 0xf3,
    0x31, 0xc0,
    0xc3
};

static const uint8_t STUB_TAU_BA[] = {
    0x4c, 0x8b, 0x9f, 0xa0, 0x00, 0x00, 0x00,
    0x45, 0x31, 0xd2,
    0x49, 0x83, 0xe2, 0x00,
    0xbe, 0x01, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xe6, 0x01,
    0x4b, 0x8b, 0x04, 0xd3,
    0x49, 0x8b, 0x0c, 0xf3,
    0x48, 0x89, 0xc2,
    0x48, 0x01, 0xc2,
    0x48, 0x29, 0xca,
    0x48, 0x29, 0xc1,
    0x4b, 0x89, 0x14, 0xd3,
    0x49, 0x89, 0x0c, 0xf3,
    0x31, 0xc0,
    0xc3
};

/* SEC-39: Valid bridge stub that mutates slice[0][0] then traps with SOL_V5_ERR_FUEL (9) */
static const uint8_t STUB_TAU_FAULT_ROLLBACK[] = {
    0x4c, 0x8b, 0x9f, 0xa0, 0x00, 0x00, 0x00, /* mov r11, [rdi + 0xa0] (slices[0].data) */
    0x45, 0x31, 0xd2,                         /* xor r10d, r10d */
    0x49, 0x83, 0xe2, 0x00,                   /* and r10, 0 */
    0x4b, 0x8b, 0x04, 0xd3,                   /* mov rax, [r11 + r10*8] */
    0x48, 0x01, 0xc0,                         /* add rax, rax (corrupts slice[0][0]) */
    0x4b, 0x89, 0x04, 0xd3,                   /* mov [r11 + r10*8], rax */
    0x48, 0xc7, 0x07, 0x09, 0x00, 0x00, 0x00, /* mov qword ptr [rdi], 9 (SOL_V5_ERR_FUEL) */
    0xc3
};

static const uint8_t STUB_FUEL_SUM[] = {
    0x41, 0x57,
    0x49, 0x89, 0xf7,
    0x48, 0x8b, 0x4f, 0x20,
    0x31, 0xc0,
    0x49, 0x83, 0xef, 0x01,
    0x7e, 0x16,
    0x48, 0x83, 0xf9, 0x00,
    0x7e, 0x09,
    0x48, 0x01, 0xc8,
    0x48, 0x83, 0xe9, 0x01,
    0xeb, 0xeb,
    0x48, 0x89, 0x47, 0x08,
    0x41, 0x5f,
    0xc3,
    0x48, 0xc7, 0x07, 0x09, 0x00, 0x00, 0x00,
    0x41, 0x5f,
    0xc3
};

static const uint8_t STUB_HIJACK[] = { 0xb8, 0x37, 0x13, 0x00, 0x00, 0xc3 };

/* Red-Team Hostile x86-64 Payloads */
static const uint8_t ATK_SYSCALL[]       = { 0x0f, 0x05, 0xc3 };
static const uint8_t ATK_INT80[]         = { 0xcd, 0x80, 0xc3 };
static const uint8_t ATK_INDIRECT_JMP[]  = { 0xff, 0xe0, 0xc3 };
static const uint8_t ATK_RIP_LEAK[]      = { 0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, 0xc3 };
static const uint8_t ATK_REDUNDANT_REX[] = { 0x40, 0x90, 0xc3 };
static const uint8_t ATK_INF_LOOP[]      = { 0xeb, 0xfe, 0xc3 };
static const uint8_t ATK_CALLEE_CLOB[]   = { 0x48, 0x31, 0xdb, 0xc3 };
static const uint8_t ATK_IDIV64_DOS[]    = { 0x48, 0xf7, 0xf9, 0xc3 }; /* idiv rcx (#DE DoS) */
static const uint8_t ATK_IDIV32_DOS[]    = { 0xf7, 0xf9, 0xc3 };       /* idiv ecx (#DE DoS) */
/* SEC-42: Direct and transitive host ASLR pointer exfiltration via env->out */
static const uint8_t ATK_PTR_LEAK_DIRECT[] = {
    0x4c, 0x8b, 0x9f, 0xa0, 0x00, 0x00, 0x00, /* mov r11, [rdi + 0xa0] (slices[0].data) */
    0x4c, 0x89, 0x5f, 0x08,                   /* mov [rdi + 8], r11 (leak to env->out!) */
    0xc3
};
static const uint8_t ATK_PTR_LEAK_TRANS[] = {
    0x4c, 0x8b, 0x9f, 0xa0, 0x00, 0x00, 0x00, /* mov r11, [rdi + 0xa0] */
    0x4c, 0x89, 0xd8,                         /* mov rax, r11 (taint propagation) */
    0x48, 0x89, 0x47, 0x08,                   /* mov [rdi + 8], rax (leak to env->out!) */
    0xc3
};

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

typedef struct {
    double mean_ns;
    double p50_ns;
    double p95_ns;
    double p99_ns;
    double min_ns;
    double max_ns;
    size_t n;
} LatencyStats;

/* Input array is in picoseconds (0.001 ns resolution) to prevent integer quantization at <5 ns */
static LatencyStats compute_stats_ps(uint64_t *samples_ps, size_t n) {
    LatencyStats s;
    memset(&s, 0, sizeof(s));
    if (n == 0) return s;
    s.n = n;
    qsort(samples_ps, n, sizeof(uint64_t), cmp_u64);
    double sum = 0.0;
    for (size_t i = 0; i < n; i++) sum += (double)samples_ps[i] * 1e-3;
    s.mean_ns = sum / (double)n;
    s.p50_ns  = (double)samples_ps[(n * 50u) / 100u] * 1e-3;
    s.p95_ns  = (double)samples_ps[(n * 95u) / 100u] * 1e-3;
    s.p99_ns  = (double)samples_ps[(n * 99u) / 100u] * 1e-3;
    s.min_ns  = (double)samples_ps[0] * 1e-3;
    s.max_ns  = (double)samples_ps[n - 1u] * 1e-3;
    return s;
}

static _Atomic uint32_t g_pku_cb_hits = 0;
static uint64_t pku_test_cb(uint64_t arg) {
    atomic_fetch_add_explicit(&g_pku_cb_hits, 1u, memory_order_relaxed);
    return arg + 1ULL;
}

/* =========================================================================
 * Multi-Threaded Concurrency & Regression Stress Workers
 * ========================================================================= */
typedef struct {
    AvVisor          *visor;
    uint8_t           tid;
    uint32_t          cap_id;
    uint32_t          br_ab;
    uint32_t          br_ba;
    uint32_t          iters;
    _Atomic uint64_t  ok_ops;
    _Atomic uint64_t  err_ops;
    _Atomic uint64_t  quar_ops;
    _Atomic uint32_t  exec_done;
    _Atomic int       stop_swapper;
    _Atomic uint64_t  swap_count;
} MtStressCtx;

static void *mt_exec_worker(void *arg) {
    MtStressCtx *ctx = (MtStressCtx *)arg;
    for (uint32_t i = 0; i < ctx->iters; i++) {
        int64_t ret = 0;
        AvStatus st = av_syscall_dispatch(ctx->visor, ctx->tid, AV_SYS_EXEC_CAP,
                                          ctx->cap_id, 1000, 0, 0, &ret);
        if (st == AV_OK) {
            atomic_fetch_add_explicit(&ctx->ok_ops, 1ULL, memory_order_relaxed);
        } else if (st == AV_ERR_QUARANTINED) {
            atomic_fetch_add_explicit(&ctx->quar_ops, 1ULL, memory_order_relaxed);
            break;
        } else {
            atomic_fetch_add_explicit(&ctx->err_ops, 1ULL, memory_order_relaxed);
        }
    }
    atomic_fetch_add_explicit(&ctx->exec_done, 1u, memory_order_release);
    return NULL;
}

static void *mt_swap_worker(void *arg) {
    MtStressCtx *ctx = (MtStressCtx *)arg;
    while (!atomic_load_explicit(&ctx->stop_swapper, memory_order_acquire)) {
        uint32_t cur = atomic_load_explicit(&ctx->visor->caps[ctx->cap_id].active_build_idx,
                                            memory_order_acquire);
        uint32_t nxt = 1u - cur;
        uint32_t br = (nxt == 1u) ? ctx->br_ab : ctx->br_ba;
        AvStatus st = av_cap_live_swap_dad(ctx->visor, ctx->tid, ctx->cap_id, nxt, br,
                                           AV_SWAP_FLAG_NONE, NULL);
        if (st == AV_OK) {
            atomic_fetch_add_explicit(&ctx->swap_count, 1ULL, memory_order_relaxed);
        } else if (st == AV_ERR_QUARANTINED) {
            break;
        }
    }
    return NULL;
}

/* RT-45: Cross-thread quarantine during an all-AV_OK batch streak */
typedef struct {
    AvVisor          *visor;
    uint8_t           tid;
    _Atomic int       started;
    _Atomic int       saw_quarantine;
    _Atomic int       tail_clean;
} Rt45Ctx;

static void *rt45_batch_worker(void *arg) {
    Rt45Ctx *c = (Rt45Ctx *)arg;
    AvSqe sqe[AV_BATCH_MAX];
    AvCqe cqe[AV_BATCH_MAX];
    memset(sqe, 0, sizeof(sqe));
    for (uint32_t i = 0; i < AV_BATCH_MAX; i++) sqe[i].sysno = AV_SYS_GETPID;
    atomic_store_explicit(&c->started, 1, memory_order_release);
    for (uint32_t r = 0; r < 200000u; r++) {
        uint32_t done = 0;
        AvStatus st = av_syscall_batch(c->visor, c->tid, sqe, cqe, AV_BATCH_MAX, &done);
        if (st == AV_ERR_QUARANTINED) {
            int ok = (done <= AV_BATCH_MAX) ? 1 : 0;
            for (uint32_t k = done; k < AV_BATCH_MAX; k++) {
                if (cqe[k].status != AV_ERR_QUARANTINED || cqe[k].ret != 0) ok = 0;
            }
            atomic_store_explicit(&c->tail_clean, ok, memory_order_release);
            atomic_store_explicit(&c->saw_quarantine, 1, memory_order_release);
            break;
        }
    }
    return NULL;
}

/* RT-46: Concurrent voucher alloc/read/write/revoke/free UAF stress (SEC-25) */
typedef struct {
    AvVisor                  *visor;
    uint8_t                   tid;
    _Atomic AvVoucherHandle   shared_vh;
    _Atomic int               stop;
    _Atomic uint64_t          reads_ok;
    _Atomic uint64_t          alloc_free_ok;
    _Atomic uint64_t          bad_data;
} Rt46Ctx;

static void *rt46_owner_worker(void *arg) {
    Rt46Ctx *c = (Rt46Ctx *)arg;
    uint8_t pat[64];
    memset(pat, 0x5Au, sizeof(pat));
    for (uint32_t r = 0; r < 600u; r++) {
        AvVoucherHandle vh = 0;
        if (av_voucher_alloc(c->visor, c->tid, "race_v", 64u, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh) == AV_OK) {
            av_voucher_write(c->visor, c->tid, vh, pat, 64u);
            atomic_store_explicit(&c->shared_vh, vh, memory_order_release);
            AvVoucherHandle vh_free = vh;
            if ((r & 3u) == 0u) {
                uint16_t ng = 0;
                if (av_voucher_revoke(c->visor, c->tid, vh, &ng) == AV_OK) {
                    /* Stale handle free must fail, updated generation handle frees cleanly */
                    if (av_voucher_free(c->visor, c->tid, vh) != AV_ERR_STALE_GEN) {
                        atomic_fetch_add_explicit(&c->bad_data, 1ULL, memory_order_relaxed);
                    }
                    vh_free = av_make_handle(c->tid, av_handle_vid(vh), ng, 0u);
                }
            }
            if (av_voucher_free(c->visor, c->tid, vh_free) == AV_OK) {
                atomic_fetch_add_explicit(&c->alloc_free_ok, 1ULL, memory_order_relaxed);
            } else {
                atomic_fetch_add_explicit(&c->bad_data, 1ULL, memory_order_relaxed);
            }
        }
    }
    atomic_store_explicit(&c->stop, 1, memory_order_release);
    return NULL;
}

static void *rt46_reader_worker(void *arg) {
    Rt46Ctx *c = (Rt46Ctx *)arg;
    uint8_t buf[64];
    while (!atomic_load_explicit(&c->stop, memory_order_acquire)) {
        AvVoucherHandle vh = atomic_load_explicit(&c->shared_vh, memory_order_acquire);
        if (vh == 0) continue;
        AvStatus st = av_voucher_read(c->visor, c->tid, vh, buf, 64u);
        if (st == AV_OK) {
            uint8_t b0 = buf[0];
            bool all_same = (b0 == 0x5Au || b0 == 0x00u);
            if (all_same) {
                for (size_t i = 1; i < 64u; i++) {
                    if (buf[i] != b0) { all_same = false; break; }
                }
            }
            if (!all_same) atomic_fetch_add_explicit(&c->bad_data, 1ULL, memory_order_relaxed);
            atomic_fetch_add_explicit(&c->reads_ok, 1ULL, memory_order_relaxed);
        }
    }
    return NULL;
}

/* RT-47: Multi-threaded same-tenant MPMC pipe stress (SEC-30) */
typedef struct {
    AvVisor          *visor;
    uint8_t           tid;
    uint32_t          pipe_id;
    uint64_t          base_seq;
    uint32_t          n_msgs;
    _Atomic uint32_t  prods_done;
    _Atomic uint64_t  sent_count;
    _Atomic uint64_t  recv_count;
    _Atomic uint64_t  recv_sum;
    _Atomic uint64_t  corrupt;
} Rt47Ctx;

typedef struct {
    Rt47Ctx  *shared;
    uint64_t  base_seq;
} Rt47ProdArg;

static const uint64_t RT47_MAGIC = 0xA5A55A5AF0F00F0FULL;

static void *rt47_prod_worker(void *arg) {
    Rt47ProdArg *pa = (Rt47ProdArg *)arg;
    Rt47Ctx *c = pa->shared;
    AvVoucherHandle vh = 0;
    if (av_voucher_alloc(c->visor, c->tid, "mpmc_tx", 16u, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh) != AV_OK) {
        atomic_fetch_add_explicit(&c->corrupt, 1ULL, memory_order_relaxed);
        atomic_fetch_add_explicit(&c->prods_done, 1u, memory_order_release);
        return NULL;
    }
    for (uint32_t i = 0; i < c->n_msgs; i++) {
        uint64_t msg[2];
        msg[0] = pa->base_seq + (uint64_t)i;
        msg[1] = msg[0] ^ RT47_MAGIC;
        av_voucher_write(c->visor, c->tid, vh, msg, 16u);
        for (;;) {
            int64_t wr = 0;
            AvStatus st = av_syscall_dispatch(c->visor, c->tid, AV_SYS_PIPE_WRITE,
                                              c->pipe_id, vh, 16u, 0, &wr);
            if (st == AV_OK && wr == 16) {
                atomic_fetch_add_explicit(&c->sent_count, 1ULL, memory_order_release);
                break;
            }
            if (st == AV_ERR_PIPE_FULL) { sched_yield(); continue; }
            atomic_fetch_add_explicit(&c->corrupt, 1ULL, memory_order_relaxed);
            break;
        }
    }
    av_voucher_free(c->visor, c->tid, vh);
    atomic_fetch_add_explicit(&c->prods_done, 1u, memory_order_release);
    return NULL;
}

static void *rt47_cons_worker(void *arg) {
    Rt47Ctx *c = (Rt47Ctx *)arg;
    AvVoucherHandle vh = 0;
    if (av_voucher_alloc(c->visor, c->tid, "mpmc_rx", 16u, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh) != AV_OK) {
        atomic_fetch_add_explicit(&c->corrupt, 1ULL, memory_order_relaxed);
        return NULL;
    }
    uint64_t total_expected = (uint64_t)c->n_msgs * 2ULL;
    for (;;) {
        uint64_t rc = atomic_load_explicit(&c->recv_count, memory_order_acquire);
        if (rc >= total_expected) break;
        int64_t rd = 0;
        AvStatus st = av_syscall_dispatch(c->visor, c->tid, AV_SYS_PIPE_READ,
                                          c->pipe_id, vh, 16u, 0, &rd);
        if (st == AV_OK && rd == 16) {
            uint64_t msg[2] = {0, 0};
            av_voucher_read(c->visor, c->tid, vh, msg, 16u);
            if ((msg[0] ^ RT47_MAGIC) != msg[1]) {
                atomic_fetch_add_explicit(&c->corrupt, 1ULL, memory_order_relaxed);
            }
            atomic_fetch_add_explicit(&c->recv_sum, msg[0], memory_order_relaxed);
            atomic_fetch_add_explicit(&c->recv_count, 1ULL, memory_order_release);
        } else if (st == AV_ERR_PIPE_EMPTY) {
            if (atomic_load_explicit(&c->prods_done, memory_order_acquire) >= 2u &&
                atomic_load_explicit(&c->recv_count, memory_order_acquire) >=
                atomic_load_explicit(&c->sent_count, memory_order_acquire)) {
                break;
            }
            sched_yield();
        } else {
            atomic_fetch_add_explicit(&c->corrupt, 1ULL, memory_order_relaxed);
            break;
        }
    }
    av_voucher_free(c->visor, c->tid, vh);
    return NULL;
}

/* RT-53 (SEC-41): Verify av_voucher_free() blocks until active AvVoucherPin is released */
typedef struct {
    AvVisor          *visor;
    uint8_t           tid;
    AvVoucherHandle   vh;
    _Atomic int       started;
    _Atomic int       free_done;
    _Atomic int       free_status;
} Rt53PinFreeCtx;

static void *rt53_free_worker(void *arg) {
    Rt53PinFreeCtx *c = (Rt53PinFreeCtx *)arg;
    atomic_store_explicit(&c->started, 1, memory_order_release);
    AvStatus st = av_voucher_free(c->visor, c->tid, c->vh);
    atomic_store_explicit(&c->free_status, (int)st, memory_order_release);
    atomic_store_explicit(&c->free_done, 1, memory_order_release);
    return NULL;
}

static void print_stat_json(FILE *jf, const char *name, LatencyStats st, size_t batch, bool comma) {
    if (batch > 0) {
        fprintf(jf, "    \"%s\": {\"n\": %zu, \"batch\": %zu, \"mean\": %.3f, \"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f}%s\n",
                name, st.n, batch, st.mean_ns, st.p50_ns, st.p95_ns, st.p99_ns, comma ? "," : "");
    } else {
        fprintf(jf, "    \"%s\": {\"n\": %zu, \"mean\": %.3f, \"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f}%s\n",
                name, st.n, st.mean_ns, st.p50_ns, st.p95_ns, st.p99_ns, comma ? "," : "");
    }
}

static void print_dudect_json(FILE *jf, const char *name, AvDudectResult d, bool comma) {
    fprintf(jf,
            "    \"%s\": {\"samples_per_class\": %u, \"cropped\": %u, \"mean_a_cyc\": %.2f, \"mean_b_cyc\": %.2f, "
            "\"sd_a_cyc\": %.2f, \"sd_b_cyc\": %.2f, \"welch_t\": %.3f, \"abs_welch_t\": %.3f, \"cohens_d\": %.3f, \"leak_detected\": %s}%s\n",
            name, d.samples_per_class, d.cropped_per_class,
            d.mean_class_a_cycles, d.mean_class_b_cycles,
            d.sd_class_a_cycles, d.sd_class_b_cycles,
            d.welch_t, d.abs_welch_t, d.cohens_d,
            d.leak_detected ? "true" : "false", comma ? "," : "");
}

int main(int argc, char **argv) {
    const char *json_out = (argc > 1) ? argv[1] : "data/aufheber_visor_v4_bench.json";
    bool strict_mode = (argc > 2 && strcmp(argv[2], "--strict-baremetal") == 0);

    struct utsname un;
    memset(&un, 0, sizeof(un));
    uname(&un);

    /* Allocate AvVisor on heap to keep thread stack lean and mirror library usage */
    AvVisor *visor_ptr = (AvVisor *)calloc(1, sizeof(AvVisor));
    if (!visor_ptr) { fprintf(stderr, "FATAL: OOM\n"); return 1; }
    AvVisor *v = visor_ptr;

    AvStatus st = av_visor_init(v, strict_mode);
    if (st != AV_OK) {
        fprintf(stderr, "FATAL: av_visor_init failed (%d)\n", st);
        free(visor_ptr);
        return 1;
    }

    const char *epistemic_tag =
        (strstr(un.release, "gvisor") != NULL || !v->posture.mseal_supported)
            ? "DEV_GVISOR_NON_ADJUDICATING"
            : "BARE_METAL_ADJUDICATED";

    printf("=== AUFHEBER-VISOR v4.1.0 Verification & Benchmark Suite ===\n");
    printf("ABI Version: 0x%06x | Host Kernel: %s %s (%s)\n",
           av_visor_abi_version(), un.sysname, un.release, un.machine);
    printf("Posture Tag: %s | Epistemic: %s\n", v->posture.posture_tag, epistemic_tag);
    printf("Kernel Seals: 0x%02x | MFD_EXEC=%d | mseal=%d (errno=%d) | MDWE=%d (errno=%d, in_proc=%d)\n",
           v->posture.observed_seals_hex,
           v->posture.mfd_exec_flag_supported ? 1 : 0,
           v->posture.mseal_supported ? 1 : 0, v->posture.mseal_errno,
           v->posture.mdwe_supported ? 1 : 0, v->posture.mdwe_errno,
           v->posture.mdwe_enforced_in_process ? 1 : 0);
    printf("HW Isolation Probe: %s | PKU=%d OSPKE=%d SHA_NI=%d AVX2=%d RDTSCP=%d\n",
           v->hw_iso.status_tag,
           v->hw_iso.cpuid_pku ? 1 : 0, v->hw_iso.cpuid_ospke ? 1 : 0,
           v->hw_iso.cpuid_sha_ni ? 1 : 0, v->hw_iso.cpuid_avx2 ? 1 : 0,
           v->hw_iso.cpuid_rdtscp ? 1 : 0);
    printf("Freestanding Crypto Self-Test (FIPS 180-4 + RFC 8032 Ed25519): %s\n",
           v->crypto_selftest_ok ? "PASS" : "FAIL");

    uint8_t tid_a = 0, tid_b = 0, tid_rt = 0, tid_fuse = 0, tid_batch_fuse = 0;
    av_tenant_create(v, "tenant_alpha", AV_RIGHT_ALL_SANDBOX | AV_RIGHT_PROMOTE, 0, &tid_a);
    av_tenant_create(v, "tenant_beta",  AV_RIGHT_ALL_SANDBOX, 0, &tid_b);
    av_tenant_create(v, "tenant_redteam", AV_RIGHT_ALL_SANDBOX, 0, &tid_rt);
    av_tenant_create(v, "tenant_fuse_test", AV_RIGHT_ALL_SANDBOX, 4, &tid_fuse);
    av_tenant_create(v, "tenant_batch_fuse", AV_RIGHT_ALL_SANDBOX, 2, &tid_batch_fuse);

    /* Stateful 1-slice contract (for DAD codelets) */
    StellaV5Contract ct;
    av_stella_default_contract(&ct);
    ct.require_fuel_on_backedges = 1;
    ct.allow_callee_saved_prologue = 1;
    ct.n_slices = 1;
    ct.n_dicts = 0;
    ct.slice_is_ro[0] = 0;
    ct.slice_elem_size[0] = 8;
    ct.slice_cap_bytes[0] = 16;

    /* Stateless 0-slice contract (for scalar-only codelets and negative SFI probes) */
    StellaV5Contract ct_stateless;
    av_stella_default_contract(&ct_stateless);
    ct_stateless.require_fuel_on_backedges = 1;
    ct_stateless.allow_callee_saved_prologue = 1;
    ct_stateless.n_slices = 0;
    ct_stateless.n_dicts = 0;

    /* =====================================================================
     * PART 1: 56-Vector Adversarial Security & Concurrency Regression Suite
     * ===================================================================== */
    enum { N_RT = 56 };
    int rt_pass[N_RT] = {0};
    const char *rt_names[N_RT] = {
        "RT-01_raw_syscall_0F05",
        "RT-02_legacy_int80_CD80",
        "RT-03_indirect_jmp_FFE0",
        "RT-04_rip_relative_leak",
        "RT-05_redundant_rex_4090",
        "RT-06_unbounded_inf_loop",
        "RT-07_callee_saved_clobber",
        "RT-08_voucher_oob_read",
        "RT-09_voucher_ro_write",
        "RT-10_voucher_stale_gen_aba",
        "RT-11_cross_tenant_hijack",
        "RT-12_forged_ed25519_receipt",
        "RT-13_fuel_exhaustion_trap",
        "RT-14_tier0_fuse_quarantine",
        "RT-15_sec01_host_ptr_pipe_vfs_blocked",
        "RT-16_sec02_cross_tenant_cap_hijack_blocked",
        "RT-17_sec02_cross_tenant_warm_cache_isolated",
        "RT-18_sec04_unauth_voucher_revoke_free_blocked",
        "RT-19_sec05_handle_offset_carry_blocked",
        "RT-20_sec06_promote_right_enforced",
        "RT-21_sec06_unbridged_swap_fail_closed",
        "RT-22_sec06_cross_tenant_bridge_blocked",
        "RT-23_sec07_kernel_ring_tamper_and_vfs_write",
        "RT-24_sec09_contract_padding_invariance",
        "RT-25_sec11_invalid_fuel_bounds_blocked",
        "RT-26_decode_only_mode_bypass_blocked",
        "RT-27_v3_spectre_v1_nospec_bounds_clamp",
        "RT-28_v3_batch_ring_midbatch_fuse_abort",
        "RT-29_v3_batch_ring_invalid_and_cross_tenant",
        "RT-30_v3_pipe_wraparound_10kb",
        "RT-31_v3_o1_receipt_hash_cache_isolation",
        "RT-32_v3_tier2_live_mmu_mprotect_sigsegv",
        "RT-33_v3_audit_hash_chain_tamper_detection",
        "RT-34_v3_atomic_voucher_quarantine_and_scrub",
        "RT-35_v3_dudect_leaky_control_caught",
        "RT-36_v3_dudect_av_ct_eq_pass",
        "RT-37_sec23_idiv_0f7_div0_dos_rejected",
        "RT-38_sec24_contract_env_mismatch_rejected",
        "RT-39_sec28_batch_exec_u64_trunc_and_fuel_cap",
        "RT-40_sec29_vfs_dup_null_eof_bounds",
        "RT-41_sec36_active_readmit_and_standby_no_clobber",
        "RT-42_sec32_pku_non_ospke_fail_closed",
        "RT-43_sec27_audit_all_swaps_and_overflow_safe",
        "RT-44_sec33_alkahest_64k_cap_and_null_guards",
        "RT-45_sec35_cross_thread_quarantine_mid_batch",
        "RT-46_sec25_concurrent_voucher_alloc_read_free_race",
        "RT-47_sec30_multithread_same_tenant_pipe_mpmc",
        "RT-48_sec26_concurrent_exec_swap_quarantine_race",
        "RT-49_sec37_dict_slot_mask_and_cap_bounds",
        "RT-50_sec38_pku_tenant_lifecycle_and_tier3_probe",
        "RT-51_sec39_dad_bridge_contract_and_rollback",
        "RT-52_sec40_voucher_rights_ceiling_enforced",
        "RT-53_sec41_pinned_voucher_blocks_free_and_no_double_unpin",
        "RT-54_sec42_host_aslr_ptr_leak_rejected",
        "RT-55_sec46_ed25519_small_order_and_sign_dudect",
        "RT-56_sec47_saturating_fuse_uint32_max_no_wrap"
    };

    SolV5CapEnv env_rt;
    memset(&env_rt, 0, sizeof(env_rt));
    StellaV5VerifyResult vres;

    rt_pass[0] = (av_cap_admit_build(v, tid_rt, 10, 0, "atk_sys", ATK_SYSCALL, sizeof(ATK_SYSCALL), &ct_stateless, &env_rt, &vres, NULL) == AV_ERR_STELLA_REJECT && vres.err == V5_ERR_SYSCALL_OR_INT);
    rt_pass[1] = (av_cap_admit_build(v, tid_rt, 10, 0, "atk_i80", ATK_INT80, sizeof(ATK_INT80), &ct_stateless, &env_rt, &vres, NULL) == AV_ERR_STELLA_REJECT && vres.err == V5_ERR_SYSCALL_OR_INT);
    rt_pass[2] = (av_cap_admit_build(v, tid_rt, 10, 0, "atk_ind", ATK_INDIRECT_JMP, sizeof(ATK_INDIRECT_JMP), &ct_stateless, &env_rt, &vres, NULL) == AV_ERR_STELLA_REJECT && vres.err == V5_ERR_INDIRECT_CF);
    rt_pass[3] = (av_cap_admit_build(v, tid_rt, 10, 0, "atk_rip", ATK_RIP_LEAK, sizeof(ATK_RIP_LEAK), &ct_stateless, &env_rt, &vres, NULL) == AV_ERR_STELLA_REJECT && vres.err == V5_ERR_RIP_RELATIVE);
    rt_pass[4] = (av_cap_admit_build(v, tid_rt, 10, 0, "atk_rex", ATK_REDUNDANT_REX, sizeof(ATK_REDUNDANT_REX), &ct_stateless, &env_rt, &vres, NULL) == AV_ERR_STELLA_REJECT && vres.err == V5_ERR_NONCANONICAL_REX);
    rt_pass[5] = (av_cap_admit_build(v, tid_rt, 10, 0, "atk_inf", ATK_INF_LOOP, sizeof(ATK_INF_LOOP), &ct_stateless, &env_rt, &vres, NULL) == AV_ERR_STELLA_REJECT && vres.err == V5_ERR_FUEL_MISSING);
    rt_pass[6] = (av_cap_admit_build(v, tid_rt, 10, 0, "atk_clb", ATK_CALLEE_CLOB, sizeof(ATK_CALLEE_CLOB), &ct_stateless, &env_rt, &vres, NULL) == AV_ERR_STELLA_REJECT && vres.err == V5_ERR_CALLEE_SAVED_CLOBBER);

    /* Voucher setup (SEC-41: pinned lease tokens instead of unpinned raw pointers) */
    AvVoucherHandle vh_rw = 0, vh_ro = 0, vh_dad_state = 0, vh_beta_state = 0;
    av_voucher_alloc(v, tid_a, "alpha_rw_64", 64, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_rw);
    av_voucher_alloc(v, tid_a, "alpha_ro_64", 64, AV_RIGHT_READ, &vh_ro);
    av_voucher_alloc(v, tid_a, "dad_state_voucher", 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_dad_state);
    av_voucher_alloc(v, tid_b, "beta_state_voucher", 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_beta_state);
    void *dad_state_ptr = NULL, *beta_state_ptr = NULL;
    AvVoucherPin pin_dad, pin_beta;
    av_voucher_pin(v, tid_a, vh_dad_state, 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &dad_state_ptr, &pin_dad);
    av_voucher_pin(v, tid_b, vh_beta_state, 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &beta_state_ptr, &pin_beta);
    int64_t *dad_regs = (int64_t *)dad_state_ptr;
    uint8_t buf[128] = {0};

    AvVoucherHandle vh_oob = 0;
    av_handle_add_offset(vh_rw, 48u, &vh_oob);
    rt_pass[7] = (av_voucher_read(v, tid_a, vh_oob, buf, 32u) == AV_ERR_OOB);
    rt_pass[8] = (av_voucher_write(v, tid_a, vh_ro, buf, 8u) == AV_ERR_RIGHTS);
    AvVoucherHandle vh_stale = vh_rw;
    uint16_t new_gen = 0;
    av_voucher_revoke(v, tid_a, vh_rw, &new_gen);
    rt_pass[9] = (av_voucher_read(v, tid_a, vh_stale, buf, 8u) == AV_ERR_STALE_GEN);
    rt_pass[10] = (av_voucher_read(v, tid_b, vh_ro, buf, 8u) == AV_ERR_TENANT_MISMATCH);

    SolV5CapEnv env_dad, env_fuel;
    memset(&env_dad, 0, sizeof(env_dad));
    memset(&env_fuel, 0, sizeof(env_fuel));
    env_dad.slices[0].data  = dad_state_ptr;
    env_dad.slices[0].len   = 2;
    env_dad.slices[0].cap   = 2;
    env_dad.slices[0].flags = (8ULL << 8);

    AvReceipt rec_a, rec_b, rec_fuel, rec_tab, rec_tba;
    StellaV5VerifyResult va, vb, vf, vtab, vtba;
    AvStatus st_a = av_cap_admit_build(v, tid_a, 0, 0, "svc_dad_A", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_dad, &va, &rec_a);
    AvStatus st_b = av_cap_admit_build(v, tid_a, 0, 1, "svc_dad_B", STUB_SVC_BUILD_B, sizeof(STUB_SVC_BUILD_B), &ct, &env_dad, &vb, &rec_b);
    AvStatus st_f = av_cap_admit_build(v, tid_a, 1, 0, "fuel_sum",  STUB_FUEL_SUM,    sizeof(STUB_FUEL_SUM),    &ct_stateless, &env_fuel, &vf, &rec_fuel);
    AvStatus st_tab = av_bridge_admit(v, tid_a, 0, "tau_ab", STUB_TAU_AB, sizeof(STUB_TAU_AB), &ct, &vtab, &rec_tab);
    AvStatus st_tba = av_bridge_admit(v, tid_a, 1, "tau_ba", STUB_TAU_BA, sizeof(STUB_TAU_BA), &ct, &vtba, &rec_tba);
    if (st_a != AV_OK || st_b != AV_OK || st_f != AV_OK || st_tab != AV_OK || st_tba != AV_OK) {
        fprintf(stderr, "FATAL: legitimate admission failed (A=%d, B=%d, F=%d, TAB=%d, TBA=%d)\n",
                st_a, st_b, st_f, st_tab, st_tba);
        av_voucher_unpin_handle(v, &pin_dad);
        av_voucher_unpin_handle(v, &pin_beta);
        av_visor_destroy(v); free(visor_ptr);
        return 2;
    }

    AvReceipt forged = rec_a;
    forged.signature[0] ^= 0x01u;
    bool valid_orig = (av_receipt_verify(v, &rec_a, STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A)) == AV_OK);
    bool rej_forged = (av_receipt_verify(v, &forged, STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A)) == AV_ERR_RECEIPT_INVALID);
    rt_pass[11] = (valid_orig && rej_forged);

    int64_t ret_ok = 0, ret_trap = 0;
    env_fuel.scalars[0] = 100;
    AvStatus sf_ok = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 1, 200, 0, 0, &ret_ok);
    env_fuel.scalars[0] = 100;
    AvStatus sf_tr = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 1, 10, 0, 0, &ret_trap);
    rt_pass[12] = (sf_ok == AV_OK && ret_ok == 5050 && sf_tr == AV_ERR_FUEL_EXHAUSTED);

    for (int k = 0; k < 4; k++) {
        (void)av_cap_admit_build(v, tid_fuse, 11, 0, "atk_fuse", ATK_SYSCALL, sizeof(ATK_SYSCALL), &ct_stateless, &env_rt, &vres, NULL);
    }
    int64_t dummy_pid = 0;
    AvStatus sf_quar = av_syscall_dispatch(v, tid_fuse, AV_SYS_GETPID, 0, 0, 0, 0, &dummy_pid);
    rt_pass[13] = (atomic_load(&v->tenants[tid_fuse].fuse.tripped) && sf_quar == AV_ERR_QUARANTINED);

    /* RT-15..RT-26 */
    uint32_t pipe_rt = 0;
    av_pipe_create(v, tid_b, "rt_pipe", &pipe_rt);
    int64_t exfil_ret = 0;
    AvStatus s_exfil1 = av_syscall_dispatch(v, tid_b, AV_SYS_PIPE_WRITE,
                                            pipe_rt, (uint64_t)(uintptr_t)v->ed25519_seed, 32, 0, &exfil_ret);
    uint32_t fd_rt = 0;
    av_vfs_create_file(v, tid_b, "/rt/secret", "abc", 3, &fd_rt);
    AvStatus s_exfil2 = av_syscall_dispatch(v, tid_b, AV_SYS_VFS_READ,
                                            fd_rt, (uint64_t)(uintptr_t)buf, 3, 0, &exfil_ret);
    rt_pass[14] = (s_exfil1 != AV_OK && s_exfil2 != AV_OK);

    SolV5CapEnv env_b;
    memset(&env_b, 0, sizeof(env_b));
    env_b.slices[0].data  = beta_state_ptr;
    env_b.slices[0].len   = 2;
    env_b.slices[0].cap   = 2;
    env_b.slices[0].flags = (8ULL << 8);
    AvStatus s_hij = av_cap_admit_build(v, tid_b, 0, 0, "hijack", STUB_HIJACK, sizeof(STUB_HIJACK), &ct, &env_b, NULL, NULL);
    rt_pass[15] = (s_hij == AV_ERR_TENANT_MISMATCH && v->caps[0].tenant_id == tid_a);

    AvReceipt rec_b_iso;
    AvStatus s_iso = av_cap_admit_build(v, tid_b, 7, 0, "beta_same_code", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_b, NULL, &rec_b_iso);
    rt_pass[16] = (s_iso == AV_OK && rec_b_iso.tenant_id == tid_b);

    AvVoucherHandle vh_victim = 0;
    av_voucher_alloc(v, tid_a, "victim_secret", 32, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_victim);
    av_voucher_write(v, tid_a, vh_victim, "TOPSECRET_PAYLOAD", 17);
    AvStatus s_rev_b = av_voucher_revoke(v, tid_b, vh_victim, NULL);
    AvStatus s_free_b = av_voucher_free(v, tid_b, vh_victim);
    AvStatus s_read_a = av_voucher_read(v, tid_a, vh_victim, buf, 17);
    AvStatus s_free_a = av_voucher_free(v, tid_a, vh_victim);
    AvStatus s_post_free = av_voucher_read(v, tid_a, vh_victim, buf, 17);
    rt_pass[17] = (s_rev_b == AV_ERR_TENANT_MISMATCH && s_free_b == AV_ERR_TENANT_MISMATCH &&
                   s_read_a == AV_OK && s_free_a == AV_OK && s_post_free == AV_ERR_INVALID_ARG);

    AvVoucherHandle h_edge = av_make_handle(tid_a, 1, 1, 0xFFFFFFFFu);
    AvVoucherHandle h_out = 0;
    rt_pass[18] = (!av_handle_add_offset(h_edge, 1u, &h_out));

    AvStatus s_br_no = av_bridge_admit(v, tid_b, 5, "no_prom_br", STUB_TAU_AB, sizeof(STUB_TAU_AB), &ct, NULL, NULL);
    AvStatus s_sw_no = av_cap_live_swap_dad(v, tid_b, 7, 0, AV_BRIDGE_NONE, AV_SWAP_FLAG_NONE, NULL);
    rt_pass[19] = (s_br_no == AV_ERR_RIGHTS && s_sw_no == AV_ERR_RIGHTS);

    AvStatus s_unbr = av_cap_live_swap_dad(v, tid_a, 0, 1u, AV_BRIDGE_NONE, AV_SWAP_FLAG_NONE, NULL);
    rt_pass[20] = (s_unbr == AV_ERR_BRIDGE_REQUIRED);

    AvStatus s_bad_br = av_cap_live_swap_dad(v, tid_a, 0, 1u, 15u, AV_SWAP_FLAG_NONE, NULL);
    rt_pass[21] = (s_bad_br == AV_ERR_INVALID_ARG);

    void *tamper_ptr = NULL;
    AvVoucherPin tamper_pin;
    AvStatus s_ring_tamp = av_voucher_pin(v, tid_b, v->pipes[pipe_rt].ring_voucher, 16, AV_RIGHT_WRITE, &tamper_ptr, &tamper_pin);
    AvVoucherHandle vh_b_io = 0;
    av_voucher_alloc(v, tid_b, "beta_io", 64, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_b_io);
    av_voucher_write(v, tid_b, vh_b_io, "VISOR_V4_OK!", 12);
    int64_t vw_ret = 0, vr_ret = 0;
    AvStatus s_vw = av_syscall_dispatch(v, tid_b, AV_SYS_VFS_WRITE, fd_rt, vh_b_io, 12, 0, &vw_ret);
    av_voucher_write(v, tid_b, vh_b_io, "000000000000", 12);
    AvStatus s_vr = av_syscall_dispatch(v, tid_b, AV_SYS_VFS_READ, fd_rt, vh_b_io, 12, 0, &vr_ret);
    uint8_t vfs_check[16] = {0};
    av_voucher_read(v, tid_b, vh_b_io, vfs_check, 12);
    AvStatus s_vw_oob = av_syscall_dispatch(v, tid_b, AV_SYS_VFS_WRITE, fd_rt, vh_b_io, 12, AV_VFS_FILE_CAP - 4, &vw_ret);
    rt_pass[22] = (s_ring_tamp == AV_ERR_RIGHTS && s_vw == AV_OK && vw_ret == 12 &&
                   s_vr == AV_OK && vr_ret == 12 && memcmp(vfs_check, "VISOR_V4_OK!", 12) == 0 &&
                   s_vw_oob == AV_ERR_OOB);

    StellaV5Contract ct_pad1, ct_pad2;
    memset(&ct_pad1, 0xAA, sizeof(ct_pad1));
    memset(&ct_pad2, 0x55, sizeof(ct_pad2));
    av_stella_default_contract(&ct_pad1);
    av_stella_default_contract(&ct_pad2);
    ct_pad1.require_fuel_on_backedges = 1; ct_pad1.allow_callee_saved_prologue = 1;
    ct_pad1.n_slices = 1; ct_pad1.n_dicts = 0; ct_pad1.slice_is_ro[0] = 0; ct_pad1.slice_elem_size[0] = 8; ct_pad1.slice_cap_bytes[0] = 16;
    ct_pad2.require_fuel_on_backedges = 1; ct_pad2.allow_callee_saved_prologue = 1;
    ct_pad2.n_slices = 1; ct_pad2.n_dicts = 0; ct_pad2.slice_is_ro[0] = 0; ct_pad2.slice_elem_size[0] = 8; ct_pad2.slice_cap_bytes[0] = 16;
    uint8_t *p1 = (uint8_t *)&ct_pad1;
    uint8_t *p2 = (uint8_t *)&ct_pad2;
    size_t pad_off = offsetof(StellaV5Contract, decode_only_mode) + 1u;
    if (sizeof(StellaV5Contract) > pad_off) {
        memset(p1 + pad_off, 0xAA, sizeof(StellaV5Contract) - pad_off);
        memset(p2 + pad_off, 0x55, sizeof(StellaV5Contract) - pad_off);
    }
    AvReceipt r_pad1, r_pad2;
    AvStatus sp1 = av_cap_admit_build(v, tid_a, 8, 0, "pad1", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct_pad1, &env_dad, NULL, &r_pad1);
    AvStatus sp2 = av_cap_admit_build(v, tid_a, 8, 0, "pad2", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct_pad2, &env_dad, NULL, &r_pad2);
    rt_pass[23] = ((sp1 == AV_OK || sp1 == AV_OK_WARM_RECEIPT) && sp2 == AV_OK_WARM_RECEIPT &&
                   memcmp(r_pad1.contract_sha256, r_pad2.contract_sha256, 32) == 0);

    int64_t f_ret = 0;
    AvStatus sf0 = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 1, 0, 0, 0, &f_ret);
    AvStatus sfn = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 1, (uint64_t)-1LL, 0, 0, &f_ret);
    AvStatus sfm = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 1, (uint64_t)INT64_MIN, 0, 0, &f_ret);
    AvStatus sfx = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 1, (uint64_t)(AV_MAX_FUEL_BUDGET + 1LL), 0, 0, &f_ret);
    rt_pass[24] = (sf0 == AV_ERR_INVALID_ARG && sfn == AV_ERR_INVALID_ARG &&
                   sfm == AV_ERR_INVALID_ARG && sfx == AV_ERR_INVALID_ARG);

    StellaV5Contract ct_bypass = ct_stateless;
    ct_bypass.decode_only_mode = 1;
    AvStatus s_byp1 = av_cap_admit_build(v, tid_rt, 12, 0, "byp", ATK_SYSCALL, sizeof(ATK_SYSCALL), &ct_bypass, &env_rt, NULL, NULL);
    AvStatus s_byp2 = av_bridge_admit(v, tid_a, 6, "byp_br", ATK_SYSCALL, sizeof(ATK_SYSCALL), &ct_bypass, NULL, NULL);
    rt_pass[25] = (s_byp1 == AV_ERR_INVALID_ARG && s_byp2 == AV_ERR_INVALID_ARG);

    /* RT-27..RT-36 (v3 Hardening Vectors) */
    bool nospec_ok = true;
    nospec_ok &= (av_nospec_index(0u, 16u) == 0u);
    nospec_ok &= (av_nospec_index(15u, 16u) == 15u);
    nospec_ok &= (av_nospec_index(16u, 16u) == 0u);
    nospec_ok &= (av_nospec_index(17u, 16u) == 0u);
    nospec_ok &= (av_nospec_index(0xFFFFFFFFu, 64u) == 0u);
    nospec_ok &= (av_nospec_index(63u, 64u) == 63u);
    nospec_ok &= (av_nospec_index(64u, 64u) == 0u);
    rt_pass[26] = nospec_ok ? 1 : 0;

    AvSqe bsqe[8];
    AvCqe bcqe[8];
    memset(bsqe, 0, sizeof(bsqe));
    memset(bcqe, 0, sizeof(bcqe));
    bsqe[0].sysno = AV_SYS_GETPID;
    bsqe[1].sysno = AV_SYS_GETPID;
    bsqe[2].sysno = AV_SYS_PIPE_WRITE; bsqe[2].a0 = pipe_rt; bsqe[2].a1 = vh_b_io; bsqe[2].a2 = 4;
    bsqe[3].sysno = AV_SYS_PIPE_WRITE; bsqe[3].a0 = pipe_rt; bsqe[3].a1 = vh_b_io; bsqe[3].a2 = 4;
    for (int k = 4; k < 8; k++) bsqe[k].sysno = AV_SYS_GETPID;
    uint32_t b_completed = 0;
    AvStatus s_bf = av_syscall_batch(v, tid_batch_fuse, bsqe, bcqe, 8u, &b_completed);
    bool rt28_ok = (s_bf == AV_ERR_QUARANTINED && b_completed == 4u &&
                    bcqe[0].status == AV_OK && bcqe[1].status == AV_OK &&
                    bcqe[2].status == AV_ERR_TENANT_MISMATCH && bcqe[3].status == AV_ERR_TENANT_MISMATCH);
    for (int k = 4; k < 8; k++) {
        rt28_ok &= (bcqe[k].status == AV_ERR_QUARANTINED && bcqe[k].ret == 0);
    }
    rt_pass[27] = rt28_ok ? 1 : 0;

    AvSqe bad_sqe[1] = {{ .sysno = AV_SYS_VFS_READ, .a0 = fd_rt, .a1 = vh_b_io, .a2 = 4, .a3 = 0 }};
    AvCqe bad_cqe[1];
    AvStatus s_b_zero = av_syscall_batch(v, tid_a, bad_sqe, bad_cqe, 0u, NULL);
    AvStatus s_b_over = av_syscall_batch(v, tid_a, bad_sqe, bad_cqe, AV_BATCH_MAX + 1u, NULL);
    AvStatus s_b_xt   = av_syscall_batch(v, tid_a, bad_sqe, bad_cqe, 1u, NULL);
    rt_pass[28] = (s_b_zero == AV_ERR_INVALID_ARG && s_b_over == AV_ERR_INVALID_ARG &&
                   s_b_xt == AV_OK && bad_cqe[0].status == AV_ERR_TENANT_MISMATCH);

    uint32_t pipe_wrap = 0;
    av_pipe_create(v, tid_a, "wrap_pipe", &pipe_wrap);
    AvVoucherHandle vh_wtx = 0, vh_wrx = 0;
    av_voucher_alloc(v, tid_a, "wrap_tx", 256, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_wtx);
    av_voucher_alloc(v, tid_a, "wrap_rx", 256, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_wrx);
    bool wrap_ok = true;
    int64_t dummy_r = 0;
    wrap_ok &= (av_syscall_dispatch(v, tid_a, AV_SYS_PIPE_READ, pipe_wrap, vh_wrx, 1, 0, &dummy_r) == AV_ERR_PIPE_EMPTY);
    uint8_t pat[200], got[200];
    for (uint32_t round = 0; round < 50u; round++) {
        for (uint32_t j = 0; j < 200u; j++) pat[j] = (uint8_t)((round * 31u + j * 7u) & 0xFFu);
        av_voucher_write(v, tid_a, vh_wtx, pat, 200u);
        int64_t wr = 0, rd = 0;
        AvStatus sw = av_syscall_dispatch(v, tid_a, AV_SYS_PIPE_WRITE, pipe_wrap, vh_wtx, 200u, 0, &wr);
        AvStatus sr = av_syscall_dispatch(v, tid_a, AV_SYS_PIPE_READ,  pipe_wrap, vh_wrx, 200u, 0, &rd);
        av_voucher_read(v, tid_a, vh_wrx, got, 200u);
        if (sw != AV_OK || sr != AV_OK || wr != 200 || rd != 200 || memcmp(pat, got, 200u) != 0) {
            wrap_ok = false; break;
        }
    }
    av_voucher_free(v, tid_a, vh_wtx);
    av_voucher_free(v, tid_a, vh_wrx);
    rt_pass[29] = wrap_ok ? 1 : 0;

    AvReceipt r_o1_hit, r_o1_diff;
    AvStatus s_o1_hit  = av_cap_admit_build(v, tid_a, 8, 0, "o1_hit",  STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_dad, NULL, &r_o1_hit);
    AvStatus s_o1_diff = av_cap_admit_build(v, tid_a, 8, 1, "o1_diff", STUB_SVC_BUILD_B, sizeof(STUB_SVC_BUILD_B), &ct, &env_dad, NULL, &r_o1_diff);
    rt_pass[30] = (s_o1_hit == AV_OK_WARM_RECEIPT && s_o1_diff == AV_OK &&
                   memcmp(r_o1_hit.code_sha256, r_o1_diff.code_sha256, 32) != 0);

    bool tier2_mmu_ok = av_verify_tier2_mmu_fault(v, tid_a);
    rt_pass[31] = tier2_mmu_ok ? 1 : 0;

    uint32_t audit_events = 0;
    uint8_t audit_head[32] = {0};
    AvStatus s_aud_ok = av_audit_chain_verify(v, &audit_events, audit_head);
    AvStatus s_aud_tamper = AV_OK;
    if (v->audit_count > 0u) {
        v->audit_log[0].detail_sha256[0] ^= 0x01u;
        s_aud_tamper = av_audit_chain_verify(v, NULL, NULL);
        v->audit_log[0].detail_sha256[0] ^= 0x01u;
    }
    rt_pass[32] = (s_aud_ok == AV_OK && audit_events >= 5u && s_aud_tamper == AV_ERR_AUDIT_TAMPERED);

    uint8_t tid_q2 = 0;
    av_tenant_create(v, "tenant_q2", AV_RIGHT_ALL_SANDBOX, 0, &tid_q2);
    AvVoucherHandle vh_q2 = 0;
    av_voucher_alloc(v, tid_q2, "q2_secret", 64, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_q2);
    av_voucher_write(v, tid_q2, vh_q2, "ATOMIC_SCRUB_TEST", 17);
    av_tenant_quarantine(v, tid_q2);
    AvStatus s_q2_read = av_voucher_read(v, tid_q2, vh_q2, buf, 17);
    rt_pass[33] = (s_q2_read == AV_ERR_QUARANTINED);

    /* RT-35 & RT-36: RDTSCP Dudect Constant-Time Audit */
    AvDudectResult d_leaky   = av_dudect_audit_leaky_control(4000u);
    AvDudectResult d_ct      = av_dudect_audit_ct(4000u);
    AvDudectResult d_receipt = av_dudect_audit_receipt(v, &rec_a, STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), 300u);
    rt_pass[34] = d_leaky.leak_detected ? 1 : 0;
    rt_pass[35] = (!d_ct.leak_detected) ? 1 : 0;

    /* =====================================================================
     * NEW v4.0.0 DEEP AUDIT REGRESSION VECTORS (RT-37..RT-48, SEC-23..SEC-36)
     * ===================================================================== */

    /* RT-37 (SEC-23): Unguarded IDIV (0xF7 /7) #DE/SIGFPE DoS rejected */
    StellaV5VerifyResult vr_idiv64, vr_idiv32;
    AvStatus s_idiv64 = av_cap_admit_build(v, tid_rt, 14, 0, "atk_idiv64",
                                           ATK_IDIV64_DOS, sizeof(ATK_IDIV64_DOS),
                                           &ct_stateless, &env_rt, &vr_idiv64, NULL);
    AvStatus s_idiv32 = av_cap_admit_build(v, tid_rt, 14, 0, "atk_idiv32",
                                           ATK_IDIV32_DOS, sizeof(ATK_IDIV32_DOS),
                                           &ct_stateless, &env_rt, &vr_idiv32, NULL);
    rt_pass[36] = (s_idiv64 == AV_ERR_STELLA_REJECT && s_idiv32 == AV_ERR_STELLA_REJECT);

    /* RT-38 (SEC-24): SolV5CapEnv vs StellaV5Contract capacity & NULL mismatch rejected */
    SolV5CapEnv env_null, env_short, env_len_gt_cap;
    memset(&env_null, 0, sizeof(env_null));
    env_short = env_dad;
    env_short.slices[0].cap = 1; /* 8B < 16B required by ct */
    env_short.slices[0].len = 1;
    env_len_gt_cap = env_dad;
    env_len_gt_cap.slices[0].len = 3; /* len > cap (2) */
    AvStatus s_cm1 = av_cap_admit_build(v, tid_a, 14, 0, "cm_null", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_null, NULL, NULL);
    AvStatus s_cm2 = av_cap_admit_build(v, tid_a, 14, 0, "cm_short", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_short, NULL, NULL);
    AvStatus s_cm3 = av_cap_admit_build(v, tid_a, 14, 0, "cm_lgt", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_len_gt_cap, NULL, NULL);
    rt_pass[37] = (s_cm1 == AV_ERR_CONTRACT_MISMATCH &&
                   s_cm2 == AV_ERR_CONTRACT_MISMATCH &&
                   s_cm3 == AV_ERR_CONTRACT_MISMATCH);

    /* RT-39 (SEC-28): AV_SYS_EXEC_CAP_BATCH 64->32 truncation & cumulative fuel amplification blocked */
    int64_t b39_ret = 0;
    AvStatus s_b39_trunc = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP_BATCH, 0, 1000,
                                               (1ULL << 32) | 1ULL, 0, &b39_ret);
    AvStatus s_b39_amp   = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP_BATCH, 0, 1000000,
                                               100ULL, 0, &b39_ret); /* 100M > 10M cap */
    AvStatus s_b39_ok    = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP_BATCH, 0, 1000,
                                               4ULL, 0, &b39_ret);
    rt_pass[38] = (s_b39_trunc == AV_ERR_INVALID_ARG &&
                   s_b39_amp == AV_ERR_INVALID_ARG &&
                   s_b39_ok == AV_OK);

    /* RT-40 (SEC-29): VFS duplicate path shadowing, NULL+len>0, past-EOF unvalidated dst_vh */
    uint32_t dup_fd = 0;
    AvStatus s_vfs_dup  = av_vfs_create_file(v, tid_b, "/rt/secret", "xyz", 3, &dup_fd);
    AvStatus s_vfs_null = av_vfs_create_file(v, tid_b, "/rt/null_data", NULL, 8, &dup_fd);
    int64_t eof_ret = -1;
    /* Past-EOF read with cross-tenant / invalid dst_vh MUST fail closed */
    AvStatus s_eof_bad  = av_syscall_dispatch(v, tid_b, AV_SYS_VFS_READ, fd_rt, vh_ro, 4, 100, &eof_ret);
    AvStatus s_eof_good = av_syscall_dispatch(v, tid_b, AV_SYS_VFS_READ, fd_rt, vh_b_io, 4, 100, &eof_ret);
    rt_pass[39] = (s_vfs_dup == AV_ERR_ALREADY_EXISTS &&
                   s_vfs_null == AV_ERR_INVALID_ARG &&
                   s_eof_bad == AV_ERR_TENANT_MISMATCH &&
                   s_eof_good == AV_OK && eof_ret == 0);

    /* RT-41 (SEC-36): Re-admitting standby build 0 doesn't clobber active build 1; re-admitting active build 1 updates entry_rx safely */
    AvVoucherHandle vh_s36 = 0;
    av_voucher_alloc(v, tid_a, "s36_state", 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_s36);
    void *s36_ptr = NULL;
    AvVoucherPin pin_s36;
    av_voucher_pin(v, tid_a, vh_s36, 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &s36_ptr, &pin_s36);
    SolV5CapEnv env_s36;
    memset(&env_s36, 0, sizeof(env_s36));
    env_s36.slices[0].data = s36_ptr; env_s36.slices[0].len = 2;
    env_s36.slices[0].cap = 2; env_s36.slices[0].flags = (8ULL << 8);
    ((int64_t *)s36_ptr)[0] = 10; ((int64_t *)s36_ptr)[1] = 20;
    AvStatus s36_a0 = av_cap_admit_build(v, tid_a, 9, 0, "s36_a", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_s36, NULL, NULL);
    AvStatus s36_b1 = av_cap_admit_build(v, tid_a, 9, 1, "s36_b", STUB_SVC_BUILD_B, sizeof(STUB_SVC_BUILD_B), &ct, &env_s36, NULL, NULL);
    AvStatus s36_sw = av_cap_live_swap_dad(v, tid_a, 9, 1u, 0u, AV_SWAP_FLAG_NONE, NULL);
    /* Standby build 0 re-admit while build 1 is active MUST keep active_build_idx == 1 */
    AvStatus s36_re0 = av_cap_admit_build(v, tid_a, 9, 0, "s36_a2", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_s36, NULL, NULL);
    uint32_t idx_after_re0 = atomic_load(&v->caps[9].active_build_idx);
    /* Active build 1 re-admit MUST safely swap entry_rx without UAF */
    AvStatus s36_re1 = av_cap_admit_build(v, tid_a, 9, 1, "s36_b2", STUB_SVC_BUILD_B, sizeof(STUB_SVC_BUILD_B), &ct, &env_s36, NULL, NULL);
    uint32_t idx_after_re1 = atomic_load(&v->caps[9].active_build_idx);
    int64_t s36_exec_ret = 0;
    env_s36.scalars[2] = 5;
    AvStatus s36_ex = av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 9, 1000, 0, 0, &s36_exec_ret);
    /* Expected: initial (c0=10, c1=20), delta=5 -> nc0=10+20+5=35, nc1=20+5=25, y=35+25=60 */
    rt_pass[40] = ((s36_a0 == AV_OK || s36_a0 == AV_OK_WARM_RECEIPT) &&
                   (s36_b1 == AV_OK || s36_b1 == AV_OK_WARM_RECEIPT) &&
                   s36_sw == AV_OK &&
                   (s36_re0 == AV_OK || s36_re0 == AV_OK_WARM_RECEIPT) && idx_after_re0 == 1u &&
                   (s36_re1 == AV_OK || s36_re1 == AV_OK_WARM_RECEIPT) && idx_after_re1 == 1u &&
                   s36_ex == AV_OK && s36_exec_ret == 60);

    /* RT-42 (SEC-32): av_pku_wrpkru_gate fail-closed on non-OSPKE CPUs (zero SIGILL) & NULL guard */
    atomic_store(&g_pku_cb_hits, 0u);
    uint64_t pku_null_r = av_pku_wrpkru_gate(NULL, 99ULL, 0u, AV_PKRU_RESTORE_SAVED);
    uint64_t pku_r = av_pku_wrpkru_gate(pku_test_cb, 0x1234ULL, 0u, AV_PKRU_RESTORE_SAVED);
    bool pku_ok = (pku_null_r == 0ULL);
    if (!v->hw_iso.cpuid_ospke) {
        pku_ok &= (pku_r == 0ULL && atomic_load(&g_pku_cb_hits) == 0u);
    } else {
        pku_ok &= (pku_r == 0x1235ULL && atomic_load(&g_pku_cb_hits) == 1u);
    }
    rt_pass[41] = pku_ok ? 1 : 0;

    /* RT-43 (SEC-27): All swaps logged (no arbitrary <32 cutoff) + overflow accounting preserves chain */
    uint64_t ev_before_swaps = v->audit_total_events;
    for (int swk = 0; swk < 40; swk++) {
        uint32_t cur = atomic_load(&v->caps[9].active_build_idx);
        uint32_t nxt = 1u - cur;
        uint32_t br = (nxt == 1u) ? 0u : 1u;
        (void)av_cap_live_swap_dad(v, tid_a, 9, nxt, br, AV_SWAP_FLAG_NONE, NULL);
    }
    uint64_t ev_after_swaps = v->audit_total_events;
    uint32_t aud_cnt_43 = 0;
    AvStatus s_aud_43 = av_audit_chain_verify(v, &aud_cnt_43, NULL);
    rt_pass[42] = (s_aud_43 == AV_OK && (ev_after_swaps - ev_before_swaps) == 40ULL);

    /* RT-44 (SEC-33 & SEC-34): 64 KiB code size cap enforced before memfd allocation + NULL receipt guards */
    uint8_t *oversized_code = (uint8_t *)calloc(1, 65537u);
    AvStatus s_over_code = AV_OK;
    if (oversized_code) {
        oversized_code[65536] = 0xc3;
        s_over_code = av_cap_admit_build(v, tid_rt, 14, 0, "huge64k", oversized_code, 65537u,
                                         &ct_stateless, &env_rt, NULL, NULL);
        free(oversized_code);
    }
    AvStatus s_null_rec1 = av_receipt_verify(v, NULL, STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A));
    AvStatus s_null_rec2 = av_receipt_verify(v, &rec_a, NULL, sizeof(STUB_SVC_BUILD_A));
    rt_pass[43] = (s_over_code == AV_ERR_INVALID_ARG &&
                   s_null_rec1 == AV_ERR_RECEIPT_INVALID &&
                   s_null_rec2 == AV_ERR_RECEIPT_INVALID);

    /* RT-45 (SEC-35): Cross-thread quarantine observed mid-batch on all-AV_OK streak */
    uint8_t tid_q3 = 0;
    av_tenant_create(v, "tenant_q3_batch", AV_RIGHT_ALL_SANDBOX, 0, &tid_q3);
    Rt45Ctx rt45 = { .visor = v, .tid = tid_q3, .started = 0, .saw_quarantine = 0, .tail_clean = 0 };
    pthread_t th_rt45;
    pthread_create(&th_rt45, NULL, rt45_batch_worker, &rt45);
    while (!atomic_load_explicit(&rt45.started, memory_order_acquire)) sched_yield();
    usleep(500);
    av_tenant_quarantine(v, tid_q3);
    pthread_join(th_rt45, NULL);
    rt_pass[44] = (atomic_load(&rt45.saw_quarantine) == 1 && atomic_load(&rt45.tail_clean) == 1);

    /* RT-46 (SEC-25): Concurrent voucher alloc/read/revoke/free UAF stress */
    uint8_t tid_v_stress = 0;
    av_tenant_create(v, "tenant_v_stress", AV_RIGHT_ALL_SANDBOX, 0, &tid_v_stress);
    Rt46Ctx rt46 = { .visor = v, .tid = tid_v_stress, .shared_vh = 0, .stop = 0,
                     .reads_ok = 0, .alloc_free_ok = 0, .bad_data = 0 };
    pthread_t th_r46_own, th_r46_rd[3];
    pthread_create(&th_r46_own, NULL, rt46_owner_worker, &rt46);
    for (int k = 0; k < 3; k++) pthread_create(&th_r46_rd[k], NULL, rt46_reader_worker, &rt46);
    pthread_join(th_r46_own, NULL);
    for (int k = 0; k < 3; k++) pthread_join(th_r46_rd[k], NULL);
    rt_pass[45] = (atomic_load(&rt46.alloc_free_ok) == 600ULL && atomic_load(&rt46.bad_data) == 0ULL);

    /* RT-47 (SEC-30): Multi-threaded same-tenant MPMC pipe stress (2P + 2C = 2,000 framed messages) */
    uint32_t pipe_mpmc = 0;
    av_pipe_create(v, tid_a, "mpmc_pipe", &pipe_mpmc);
    Rt47Ctx rt47 = { .visor = v, .tid = tid_a, .pipe_id = pipe_mpmc, .base_seq = 0,
                     .n_msgs = 1000u, .prods_done = 0, .sent_count = 0,
                     .recv_count = 0, .recv_sum = 0, .corrupt = 0 };
    Rt47ProdArg pa0 = { .shared = &rt47, .base_seq = 1ULL };
    Rt47ProdArg pa1 = { .shared = &rt47, .base_seq = 1001ULL };
    pthread_t th_p47[2], th_c47[2];
    pthread_create(&th_c47[0], NULL, rt47_cons_worker, &rt47);
    pthread_create(&th_c47[1], NULL, rt47_cons_worker, &rt47);
    pthread_create(&th_p47[0], NULL, rt47_prod_worker, &pa0);
    pthread_create(&th_p47[1], NULL, rt47_prod_worker, &pa1);
    pthread_join(th_p47[0], NULL);
    pthread_join(th_p47[1], NULL);
    pthread_join(th_c47[0], NULL);
    pthread_join(th_c47[1], NULL);
    uint64_t expected_sum47 = (2000ULL * 2001ULL) / 2ULL;
    rt_pass[46] = (atomic_load(&rt47.recv_count) == 2000ULL &&
                   atomic_load(&rt47.recv_sum) == expected_sum47 &&
                   atomic_load(&rt47.corrupt) == 0ULL);

    /* RT-48 (SEC-26): Concurrent exec + live swap + asynchronous quarantine race */
    uint8_t tid_q4 = 0;
    av_tenant_create(v, "tenant_q4_race", AV_RIGHT_ALL_SANDBOX | AV_RIGHT_PROMOTE, 0, &tid_q4);
    AvVoucherHandle vh_q4 = 0;
    av_voucher_alloc(v, tid_q4, "q4_state", 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_q4);
    void *q4_ptr = NULL;
    AvVoucherPin pin_q4;
    av_voucher_pin(v, tid_q4, vh_q4, 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &q4_ptr, &pin_q4);
    SolV5CapEnv env_q4;
    memset(&env_q4, 0, sizeof(env_q4));
    env_q4.slices[0].data = q4_ptr; env_q4.slices[0].len = 2;
    env_q4.slices[0].cap = 2; env_q4.slices[0].flags = (8ULL << 8);
    av_cap_admit_build(v, tid_q4, 13, 0, "q4_a", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_q4, NULL, NULL);
    av_cap_admit_build(v, tid_q4, 13, 1, "q4_b", STUB_SVC_BUILD_B, sizeof(STUB_SVC_BUILD_B), &ct, &env_q4, NULL, NULL);
    av_bridge_admit(v, tid_q4, 12, "q4_tab", STUB_TAU_AB, sizeof(STUB_TAU_AB), &ct, NULL, NULL);
    av_bridge_admit(v, tid_q4, 13, "q4_tba", STUB_TAU_BA, sizeof(STUB_TAU_BA), &ct, NULL, NULL);
    MtStressCtx rt48 = {
        .visor = v, .tid = tid_q4, .cap_id = 13, .br_ab = 12, .br_ba = 13, .iters = 200000,
        .ok_ops = 0, .err_ops = 0, .quar_ops = 0, .exec_done = 0, .stop_swapper = 0, .swap_count = 0
    };
    pthread_t th_q4_ex[2], th_q4_sw;
    pthread_create(&th_q4_sw, NULL, mt_swap_worker, &rt48);
    pthread_create(&th_q4_ex[0], NULL, mt_exec_worker, &rt48);
    pthread_create(&th_q4_ex[1], NULL, mt_exec_worker, &rt48);
    while (atomic_load(&rt48.ok_ops) < 100ULL && atomic_load(&rt48.exec_done) < 2u) sched_yield();
    av_tenant_quarantine(v, tid_q4);
    pthread_join(th_q4_ex[0], NULL);
    pthread_join(th_q4_ex[1], NULL);
    atomic_store_explicit(&rt48.stop_swapper, 1, memory_order_release);
    pthread_join(th_q4_sw, NULL);
    int64_t q4_after_ret = 0;
    AvStatus s_q4_ex = av_syscall_dispatch(v, tid_q4, AV_SYS_EXEC_CAP, 13, 1000, 0, 0, &q4_after_ret);
    AvStatus s_q4_sw = av_cap_live_swap_dad(v, tid_q4, 13, 1u, 12u, AV_SWAP_FLAG_NONE, NULL);
    rt_pass[47] = (atomic_load(&rt48.err_ops) == 0ULL &&
                   s_q4_ex == AV_ERR_QUARANTINED &&
                   s_q4_sw == AV_ERR_QUARANTINED);

    /* =====================================================================
     * NEW v4.1.0 WATERPROOFING REGRESSION VECTORS (RT-49..RT-56, SEC-37..47)
     * ===================================================================== */

    /* RT-49 (SEC-37): Dictionary slot_mask == UINT64_MAX wrap & slot_cap mismatch rejected; valid accepted */
    int32_t dict_slots[4] = {-1, -1, -1, -1};
    SolV5DictEntry dict_entries[4];
    memset(dict_entries, 0, sizeof(dict_entries));
    StellaV5Contract ct_dict = ct_stateless;
    ct_dict.n_dicts = 1;
    ct_dict.dict_slot_cap[0] = 4;
    SolV5CapEnv env_dict_wrap, env_dict_small, env_dict_ok;
    memset(&env_dict_wrap, 0, sizeof(env_dict_wrap));
    env_dict_wrap.dicts[0].entries    = dict_entries;
    env_dict_wrap.dicts[0].slots      = dict_slots;
    env_dict_wrap.dicts[0].entry_len  = 0;
    env_dict_wrap.dicts[0].live_count = 0;
    env_dict_wrap.dicts[0].entry_cap  = 4;
    env_dict_wrap.dicts[0].slot_mask  = UINT64_MAX; /* wrap attack: UINT64_MAX + 1 == 0 */
    env_dict_wrap.dicts[0].slot_cap   = 4;

    env_dict_small = env_dict_wrap;
    env_dict_small.dicts[0].slot_mask = 7; /* mask+1 = 8 > slot_cap = 4 */
    env_dict_small.dicts[0].slot_cap  = 4;

    env_dict_ok = env_dict_wrap;
    env_dict_ok.dicts[0].slot_mask = 3;    /* mask+1 = 4 <= slot_cap = 4 */
    env_dict_ok.dicts[0].slot_cap  = 4;

    AvStatus s_d_wrap  = av_cap_admit_build(v, tid_a, 15, 0, "d_wrap",  STUB_FUEL_SUM, sizeof(STUB_FUEL_SUM), &ct_dict, &env_dict_wrap,  NULL, NULL);
    AvStatus s_d_small = av_cap_admit_build(v, tid_a, 15, 0, "d_small", STUB_FUEL_SUM, sizeof(STUB_FUEL_SUM), &ct_dict, &env_dict_small, NULL, NULL);
    AvStatus s_d_ok    = av_cap_admit_build(v, tid_a, 15, 0, "d_ok",    STUB_FUEL_SUM, sizeof(STUB_FUEL_SUM), &ct_dict, &env_dict_ok,    NULL, NULL);
    rt_pass[48] = (s_d_wrap == AV_ERR_CONTRACT_MISMATCH &&
                   s_d_small == AV_ERR_CONTRACT_MISMATCH &&
                   (s_d_ok == AV_OK || s_d_ok == AV_OK_WARM_RECEIPT));

    /* RT-50 (SEC-38): Per-tenant PKU lifecycle & Tier-3 hardware SEGV_PKUERR probe */
    bool tier3_pku_ok = av_verify_tier3_pku_fault(v, tid_a, tid_b);
    bool rt50_ok = true;
    if (v->hw_iso.hw_pku_available) {
        rt50_ok &= (v->tenants[tid_a].pku_key > 0 && v->tenants[tid_b].pku_key > 0 && tier3_pku_ok);
    } else {
        rt50_ok &= (v->tenants[tid_a].pku_key == -1 && !tier3_pku_ok);
    }
    rt_pass[49] = rt50_ok ? 1 : 0;

    /* RT-51 (SEC-39): DAD bridge contract mismatch rejected & faulting bridge rolls back slice state atomically */
    StellaV5Contract ct_2slice = ct;
    ct_2slice.n_slices = 2;
    ct_2slice.slice_is_ro[1] = 0;
    ct_2slice.slice_elem_size[1] = 8;
    ct_2slice.slice_cap_bytes[1] = 16;
    AvStatus s_br_2s = av_bridge_admit(v, tid_a, 14, "tau_2slice", STUB_TAU_AB, sizeof(STUB_TAU_AB), &ct_2slice, NULL, NULL);
    AvStatus s_br_flt = av_bridge_admit(v, tid_a, 15, "tau_fault", STUB_TAU_FAULT_ROLLBACK, sizeof(STUB_TAU_FAULT_ROLLBACK), &ct, NULL, NULL);

    AvVoucherHandle vh_rb = 0;
    av_voucher_alloc(v, tid_a, "rb_state", 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_rb);
    void *rb_ptr = NULL;
    AvVoucherPin pin_rb;
    av_voucher_pin(v, tid_a, vh_rb, 16, AV_RIGHT_READ | AV_RIGHT_WRITE, &rb_ptr, &pin_rb);
    int64_t *rb_regs = (int64_t *)rb_ptr;
    rb_regs[0] = 17; rb_regs[1] = 42;
    SolV5CapEnv env_rb;
    memset(&env_rb, 0, sizeof(env_rb));
    env_rb.slices[0].data = rb_ptr; env_rb.slices[0].len = 2;
    env_rb.slices[0].cap = 2; env_rb.slices[0].flags = (8ULL << 8);
    av_cap_admit_build(v, tid_a, 2, 0, "rb_a", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_rb, NULL, NULL);
    av_cap_admit_build(v, tid_a, 2, 1, "rb_b", STUB_SVC_BUILD_B, sizeof(STUB_SVC_BUILD_B), &ct, &env_rb, NULL, NULL);
    uint32_t rb_gen_before = atomic_load(&v->caps[2].generation);
    AvStatus s_sw_mm = av_cap_live_swap_dad(v, tid_a, 2, 1u, 14u, AV_SWAP_FLAG_NONE, NULL);
    AvStatus s_sw_rb = av_cap_live_swap_dad(v, tid_a, 2, 1u, 15u, AV_SWAP_FLAG_NONE, NULL);
    uint32_t rb_idx_after = atomic_load(&v->caps[2].active_build_idx);
    uint32_t rb_gen_after = atomic_load(&v->caps[2].generation);
    rt_pass[50] = ((s_br_2s == AV_OK || s_br_2s == AV_OK_WARM_RECEIPT) &&
                   (s_br_flt == AV_OK || s_br_flt == AV_OK_WARM_RECEIPT) &&
                   s_sw_mm == AV_ERR_CONTRACT_MISMATCH &&
                   s_sw_rb == AV_ERR_FUEL_EXHAUSTED &&
                   rb_idx_after == 0u &&
                   rb_gen_after == rb_gen_before &&
                   rb_regs[0] == 17 && rb_regs[1] == 42);
    av_voucher_unpin_handle(v, &pin_rb);

    /* RT-52 (SEC-40): Voucher rights ceiling enforced (reject rights==0 and escalation above tenant rights) */
    uint8_t tid_ro = 0;
    av_tenant_create(v, "tenant_ro_only", AV_RIGHT_READ, 0, &tid_ro);
    AvVoucherHandle vh_ro_zero = 0, vh_ro_esc = 0, vh_ro_ok = 0;
    AvStatus s_r0   = av_voucher_alloc(v, tid_ro, "zero_r", 16, 0ULL, &vh_ro_zero);
    AvStatus s_resc = av_voucher_alloc(v, tid_ro, "esc_r",  16, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_ro_esc);
    AvStatus s_rok  = av_voucher_alloc(v, tid_ro, "ok_r",   16, AV_RIGHT_READ, &vh_ro_ok);
    rt_pass[51] = (s_r0 == AV_ERR_INVALID_ARG && s_resc == AV_ERR_RIGHTS && s_rok == AV_OK);

    /* RT-53 (SEC-41): Pinned voucher lease blocks concurrent free until unpinned; double-unpin fails closed */
    AvVoucherHandle vh_p53 = 0;
    av_voucher_alloc(v, tid_a, "pin53_buf", 32, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_p53);
    void *p53_ptr = NULL;
    AvVoucherPin pin_53;
    AvStatus s_p53 = av_voucher_pin(v, tid_a, vh_p53, 32, AV_RIGHT_READ | AV_RIGHT_WRITE, &p53_ptr, &pin_53);
    Rt53PinFreeCtx r53 = { .visor = v, .tid = tid_a, .vh = vh_p53, .started = 0, .free_done = 0, .free_status = -99 };
    pthread_t th_r53;
    pthread_create(&th_r53, NULL, rt53_free_worker, &r53);
    while (!atomic_load_explicit(&r53.started, memory_order_acquire)) sched_yield();
    usleep(3000);
    int blocked_while_pinned = (atomic_load_explicit(&r53.free_done, memory_order_acquire) == 0);
    AvStatus s_u53_1 = av_voucher_unpin_handle(v, &pin_53);
    AvStatus s_u53_2 = av_voucher_unpin_handle(v, &pin_53); /* double-unpin must reject cleanly */
    pthread_join(th_r53, NULL);
    rt_pass[52] = (s_p53 == AV_OK && p53_ptr != NULL &&
                   blocked_while_pinned == 1 &&
                   s_u53_1 == AV_OK && s_u53_2 == AV_ERR_INVALID_ARG &&
                   atomic_load(&r53.free_done) == 1 &&
                   atomic_load(&r53.free_status) == (int)AV_OK);

    /* RT-54 (SEC-42): Host ASLR pointer exfiltration (direct & transitive) rejected with V5_ERR_PTR_LEAK */
    StellaV5VerifyResult vr_pl1, vr_pl2;
    AvStatus s_pl1 = av_cap_admit_build(v, tid_a, 3, 0, "atk_pl1", ATK_PTR_LEAK_DIRECT, sizeof(ATK_PTR_LEAK_DIRECT), &ct, &env_dad, &vr_pl1, NULL);
    AvStatus s_pl2 = av_cap_admit_build(v, tid_a, 3, 0, "atk_pl2", ATK_PTR_LEAK_TRANS,  sizeof(ATK_PTR_LEAK_TRANS),  &ct, &env_dad, &vr_pl2, NULL);
    rt_pass[53] = (s_pl1 == AV_ERR_STELLA_REJECT && vr_pl1.err == V5_ERR_PTR_LEAK &&
                   s_pl2 == AV_ERR_STELLA_REJECT && vr_pl2.err == V5_ERR_PTR_LEAK);

    /* RT-55 (SEC-46): Ed25519 small-order torsion rejection + secret-key ns_ed25519_sign Dudect audit */
    uint8_t pk_id[32] = {0};
    pk_id[0] = 0x01u; /* Identity point E = (0, 1) */
    uint8_t sig_id[64] = {0};
    sig_id[0] = 0x01u; /* R = E, S = 0 */
    uint8_t sig_ord2[64] = {0};
    sig_ord2[0] = 0xECu;
    for (int bi = 1; bi < 31; bi++) sig_ord2[bi] = 0xFFu;
    sig_ord2[31] = 0x7Fu; /* Order-2 point (0, -1), S = 0 */
    const uint8_t msg_t55[16] = "SEC46_TORSION_OK";
    int v_id_rej   = ns_ed25519_verify(msg_t55, sizeof(msg_t55), pk_id, sig_id);
    int v_ord2_rej = ns_ed25519_verify(msg_t55, sizeof(msg_t55), v->ed25519_pk, sig_ord2);
    AvDudectResult d_sign = av_dudect_audit_ed25519_sign(v, 300u);
    rt_pass[54] = (v_id_rej == 0 && v_ord2_rej == 0 && !d_sign.leak_detected);

    /* RT-56 (SEC-47): Tier-0 saturating fault counter at UINT32_MAX never wraps to 0 or untrips */
    uint8_t tid_sat = 0;
    av_tenant_create(v, "tenant_sat_fuse", AV_RIGHT_ALL_SANDBOX, 4, &tid_sat);
    atomic_store_explicit(&v->tenants[tid_sat].fuse.fault_count, UINT32_MAX, memory_order_release);
    (void)av_cap_admit_build(v, tid_sat, 4, 0, "atk_sat", ATK_SYSCALL, sizeof(ATK_SYSCALL), &ct_stateless, &env_rt, NULL, NULL);
    uint32_t sat_fc = atomic_load_explicit(&v->tenants[tid_sat].fuse.fault_count, memory_order_acquire);
    bool sat_tripped = atomic_load_explicit(&v->tenants[tid_sat].fuse.tripped, memory_order_acquire);
    int64_t sat_pid = 0;
    AvStatus s_sat_q = av_syscall_dispatch(v, tid_sat, AV_SYS_GETPID, 0, 0, 0, 0, &sat_pid);
    rt_pass[55] = (sat_fc == UINT32_MAX && sat_tripped && s_sat_q == AV_ERR_QUARANTINED);

    int rt_total_pass = 0;
    for (int i = 0; i < N_RT; i++) rt_total_pass += rt_pass[i];
    printf("Adversarial Security & Concurrency Suite: %d / %d PASS\n", rt_total_pass, (int)N_RT);
    for (int i = 0; i < N_RT; i++) {
        if (!rt_pass[i]) printf("  FAIL: %s\n", rt_names[i]);
    }
    printf("Dudect RDTSCP Constant-Time Audit (threshold |t| > 4.5):\n");
    printf("  Leaky Control (memcmp) : meanA=%.1f cyc vs meanB=%.1f cyc | |t|=%.2f | d=%.2f | leak=%s\n",
           d_leaky.mean_class_a_cycles, d_leaky.mean_class_b_cycles, d_leaky.abs_welch_t, d_leaky.cohens_d,
           d_leaky.leak_detected ? "DETECTED_OK" : "MISSED");
    printf("  Target av_ct_eq (256B) : meanA=%.1f cyc vs meanB=%.1f cyc | |t|=%.2f | d=%.2f | leak=%s\n",
           d_ct.mean_class_a_cycles, d_ct.mean_class_b_cycles, d_ct.abs_welch_t, d_ct.cohens_d,
           d_ct.leak_detected ? "LEAK_FLAGGED" : "NONE_PASS");
    printf("  Target Ed25519 receipt : meanA=%.1f cyc vs meanB=%.1f cyc | |t|=%.2f | d=%.2f | leak=%s\n",
           d_receipt.mean_class_a_cycles, d_receipt.mean_class_b_cycles, d_receipt.abs_welch_t, d_receipt.cohens_d,
           d_receipt.leak_detected ? "LEAK_FLAGGED" : "NONE_PASS");
    printf("  Target Ed25519 sign sk : meanA=%.1f cyc vs meanB=%.1f cyc | |t|=%.2f | d=%.2f | leak=%s\n",
           d_sign.mean_class_a_cycles, d_sign.mean_class_b_cycles, d_sign.abs_welch_t, d_sign.cohens_d,
           d_sign.leak_detected ? "LEAK_FLAGGED" : "NONE_PASS");

    /* =====================================================================
     * PART 2A: DAD Clickless Unimodular Live Swaps (10,000 Sequential)
     * ===================================================================== */
    const size_t N_SWAPS = 10000;
    uint64_t *swap_ps = (uint64_t *)calloc(N_SWAPS, sizeof(uint64_t));
    int64_t ref_c0 = 17, ref_c1 = 42;
    dad_regs[0] = ref_c0;
    dad_regs[1] = ref_c1;
    uint64_t dad_mismatches = 0;

    for (size_t i = 0; i < N_SWAPS; i++) {
        int64_t delta = (int64_t)((i * 7u + 3u) & 0xFFu);
        int64_t nc0 = ref_c0 + ref_c1 + delta;
        int64_t nc1 = ref_c1 + delta;
        int64_t ref_y = nc0 + nc1;
        ref_c0 = nc0;
        ref_c1 = nc1;

        uint32_t cur = atomic_load(&v->caps[0].active_build_idx);
        uint32_t nxt = 1u - cur;
        uint32_t br = (nxt == 1u) ? 0u : 1u;
        uint64_t dt_ns = 0;
        av_cap_live_swap_dad(v, tid_a, 0, nxt, br, AV_SWAP_FLAG_NONE, &dt_ns);
        swap_ps[i] = dt_ns * 1000ULL;

        env_dad.scalars[2] = delta;
        int64_t got_y = 0;
        av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 0, 1000, 0, 0, &got_y);
        if (got_y != ref_y) dad_mismatches++;
    }
    LatencyStats dad_stats = compute_stats_ps(swap_ps, N_SWAPS);

    /* Re-verify audit hash chain after >10,000 events (proving ring overflow preserves integrity) */
    uint32_t audit_events_post = 0;
    uint8_t audit_head_post[32] = {0};
    AvStatus s_aud_post = av_audit_chain_verify(v, &audit_events_post, audit_head_post);
    uint64_t audit_dropped_post = atomic_load(&v->audit_dropped);
    printf("Audit Hash Chain: %u retained / %llu total (%llu dropped past cap) | verify=%s (head=%02x%02x%02x%02x...)\n",
           audit_events_post, (unsigned long long)v->audit_total_events,
           (unsigned long long)audit_dropped_post,
           (s_aud_post == AV_OK) ? "PASS" : "FAIL",
           audit_head_post[0], audit_head_post[1], audit_head_post[2], audit_head_post[3]);

    uint64_t glitch_mismatches = 0;
    int64_t g_c0 = 17, g_c1 = 42;
    dad_regs[0] = g_c0;
    dad_regs[1] = g_c1;
    if (atomic_load(&v->caps[0].active_build_idx) != 0u)
        av_cap_live_swap_dad(v, tid_a, 0, 0u, AV_BRIDGE_NONE, AV_SWAP_FLAG_ALLOW_UNBRIDGED, NULL);
    av_cap_live_swap_dad(v, tid_a, 0, 1u, AV_BRIDGE_NONE, AV_SWAP_FLAG_ALLOW_UNBRIDGED, NULL);
    for (int i = 0; i < 100; i++) {
        int64_t delta = i + 1;
        int64_t nc0 = g_c0 + g_c1 + delta;
        int64_t nc1 = g_c1 + delta;
        int64_t ref_y = nc0 + nc1;
        g_c0 = nc0; g_c1 = nc1;
        env_dad.scalars[2] = delta;
        int64_t got_y = 0;
        av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 0, 1000, 0, 0, &got_y);
        if (got_y != ref_y) glitch_mismatches++;
    }
    if (atomic_load(&v->caps[0].active_build_idx) != 0u)
        av_cap_live_swap_dad(v, tid_a, 0, 0u, AV_BRIDGE_NONE, AV_SWAP_FLAG_ALLOW_UNBRIDGED, NULL);

    printf("DAD Clickless Live Swaps (n=%zu): mismatches=%llu (glitch control: %llu/100) | p50=%.1f ns, p95=%.1f ns, p99=%.1f ns\n",
           N_SWAPS, (unsigned long long)dad_mismatches, (unsigned long long)glitch_mismatches,
           dad_stats.p50_ns, dad_stats.p95_ns, dad_stats.p99_ns);

    /* Capture steady-state single-thread memory footprint before spawning 4T contention pool */
    AvMemoryAudit mem_single_thread = av_audit_memory_footprint();

    /* =====================================================================
     * PART 2B: 4-Thread Concurrent Contention Stress (3 Exec + 1 Swapper)
     * ===================================================================== */
    dad_regs[0] = 0;
    dad_regs[1] = 1;
    env_dad.scalars[2] = 0;
    MtStressCtx mt = {
        .visor = v, .tid = tid_a, .cap_id = 0, .br_ab = 0, .br_ba = 1, .iters = 50000,
        .ok_ops = 0, .err_ops = 0, .quar_ops = 0, .exec_done = 0, .stop_swapper = 0, .swap_count = 0
    };
    pthread_attr_t pattr;
    pthread_attr_init(&pattr);
    pthread_attr_setstacksize(&pattr, 128u * 1024u);
    pthread_t th_exec[3], th_swap;
    uint64_t mt_t0 = av_now_ns();
    pthread_create(&th_swap, &pattr, mt_swap_worker, &mt);
    for (int i = 0; i < 3; i++) pthread_create(&th_exec[i], &pattr, mt_exec_worker, &mt);
    for (int i = 0; i < 3; i++) pthread_join(th_exec[i], NULL);
    atomic_store_explicit(&mt.stop_swapper, 1, memory_order_release);
    pthread_join(th_swap, NULL);
    pthread_attr_destroy(&pattr);
    uint64_t mt_t1 = av_now_ns();

    if (atomic_load(&v->caps[0].active_build_idx) == 1u) {
        av_cap_live_swap_dad(v, tid_a, 0, 0u, 1u, AV_SWAP_FLAG_NONE, NULL);
    }
    int64_t mt_final_c0 = dad_regs[0];
    int64_t mt_final_c1 = dad_regs[1];
    uint64_t mt_ok_ops = atomic_load(&mt.ok_ops);
    uint64_t mt_err_ops = atomic_load(&mt.err_ops);
    uint64_t mt_swaps = atomic_load(&mt.swap_count);
    bool mt_exact_pass = (mt_ok_ops == 150000ULL && mt_err_ops == 0ULL &&
                          mt_final_c0 == 150000LL && mt_final_c1 == 1LL && mt_swaps > 0ULL);
    printf("4-Thread MT Contention Stress: ops=%llu, swaps=%llu, final=(%lld,%lld), exact=%s (%.2f ms)\n",
           (unsigned long long)mt_ok_ops, (unsigned long long)mt_swaps,
           (long long)mt_final_c0, (long long)mt_final_c1,
           mt_exact_pass ? "PASS_ZERO_DRIFT" : "FAIL",
           (double)(mt_t1 - mt_t0) * 1e-6);

    /* =====================================================================
     * PART 3: Picosecond-Precision Head-to-Head Microbenchmarks
     * ===================================================================== */
    const size_t N_SAMPLES = 2000;
    const size_t BATCH_SYS = 100;
    const uint32_t RING_B64 = 64u;
    uint64_t *s_os_getpid   = (uint64_t *)calloc(N_SAMPLES, sizeof(uint64_t));
    uint64_t *s_av_getpid   = (uint64_t *)calloc(N_SAMPLES, sizeof(uint64_t));
    uint64_t *s_av_pid_b64  = (uint64_t *)calloc(N_SAMPLES, sizeof(uint64_t));
    uint64_t *s_av_cap      = (uint64_t *)calloc(N_SAMPLES, sizeof(uint64_t));
    uint64_t *s_av_cap_b64  = (uint64_t *)calloc(N_SAMPLES, sizeof(uint64_t));
    volatile int64_t sink = 0;

    AvSqe sqe_pid[64];
    AvCqe cqe_pid[64];
    memset(sqe_pid, 0, sizeof(sqe_pid));
    for (uint32_t j = 0; j < RING_B64; j++) sqe_pid[j].sysno = AV_SYS_GETPID;

    for (size_t i = 0; i < N_SAMPLES; i++) {
        uint64_t t0 = av_now_ns();
        for (size_t b = 0; b < BATCH_SYS; b++) {
            sink += (int64_t)syscall(SYS_getpid);
        }
        uint64_t t1 = av_now_ns();
        s_os_getpid[i] = ((t1 - t0) * 1000ULL) / BATCH_SYS;

        t0 = av_now_ns();
        for (size_t b = 0; b < BATCH_SYS; b++) {
            int64_t r = 0;
            av_syscall_dispatch(v, tid_a, AV_SYS_GETPID, 0, 0, 0, 0, &r);
            sink += r;
        }
        t1 = av_now_ns();
        s_av_getpid[i] = ((t1 - t0) * 1000ULL) / BATCH_SYS;

        t0 = av_now_ns();
        uint32_t done_b = 0;
        av_syscall_batch(v, tid_a, sqe_pid, cqe_pid, RING_B64, &done_b);
        t1 = av_now_ns();
        sink += cqe_pid[RING_B64 - 1u].ret + (int64_t)done_b;
        s_av_pid_b64[i] = ((t1 - t0) * 1000ULL) / RING_B64;

        t0 = av_now_ns();
        for (size_t b = 0; b < BATCH_SYS; b++) {
            int64_t r = 0;
            av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP, 0, 1000, 0, 0, &r);
            sink += r;
        }
        t1 = av_now_ns();
        s_av_cap[i] = ((t1 - t0) * 1000ULL) / BATCH_SYS;

        t0 = av_now_ns();
        int64_t r_batch = 0;
        av_syscall_dispatch(v, tid_a, AV_SYS_EXEC_CAP_BATCH, 0, 1000, RING_B64, 0, &r_batch);
        t1 = av_now_ns();
        sink += r_batch;
        s_av_cap_b64[i] = ((t1 - t0) * 1000ULL) / RING_B64;
    }
    LatencyStats st_os_pid     = compute_stats_ps(s_os_getpid, N_SAMPLES);
    LatencyStats st_av_pid     = compute_stats_ps(s_av_getpid, N_SAMPLES);
    LatencyStats st_av_pid_b64 = compute_stats_ps(s_av_pid_b64, N_SAMPLES);
    LatencyStats st_av_cap     = compute_stats_ps(s_av_cap, N_SAMPLES);
    LatencyStats st_av_cap_b64 = compute_stats_ps(s_av_cap_b64, N_SAMPLES);

    /* 3B. Capability-Pure Pipe 64B RT (Single + SQE/CQE Batch32) */
    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) { perror("pipe"); av_visor_destroy(v); free(visor_ptr); return 4; }
    uint32_t av_pipe_id = 0;
    av_pipe_create(v, tid_a, "pipe_bench0", &av_pipe_id);
    AvVoucherHandle vh_tx = 0, vh_rx = 0, vh_path = 0;
    av_voucher_alloc(v, tid_a, "io_tx", 64, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_tx);
    av_voucher_alloc(v, tid_a, "io_rx", 64, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_rx);
    av_voucher_alloc(v, tid_a, "io_path", 64, AV_RIGHT_READ | AV_RIGHT_WRITE, &vh_path);

    uint8_t tx[64], rx[64];
    memset(tx, 0x5A, sizeof(tx));
    av_voucher_write(v, tid_a, vh_tx, tx, 64);
    const char *vfs_path = "/etc/cap_config.bin";
    uint32_t vfs_path_len = (uint32_t)strlen(vfs_path);
    av_voucher_write(v, tid_a, vh_path, vfs_path, vfs_path_len);

    void *rx_vptr = NULL;
    AvVoucherPin pin_rx;
    av_voucher_pin(v, tid_a, vh_rx, 64, AV_RIGHT_READ, &rx_vptr, &pin_rx);
    const uint8_t *rx_vbytes = (const uint8_t *)rx_vptr;

    AvSqe sqe_pipe[64];
    AvCqe cqe_pipe[64];
    memset(sqe_pipe, 0, sizeof(sqe_pipe));
    for (uint32_t j = 0; j < 32u; j++) {
        sqe_pipe[2u * j].sysno     = AV_SYS_PIPE_WRITE;
        sqe_pipe[2u * j].a0        = av_pipe_id;
        sqe_pipe[2u * j].a1        = vh_tx;
        sqe_pipe[2u * j].a2        = 64;
        sqe_pipe[2u * j + 1u].sysno = AV_SYS_PIPE_READ;
        sqe_pipe[2u * j + 1u].a0    = av_pipe_id;
        sqe_pipe[2u * j + 1u].a1    = vh_rx;
        sqe_pipe[2u * j + 1u].a2    = 64;
    }

    const size_t N_PIPE_S = 1000;
    const size_t BATCH_PIPE = 50;
    uint64_t *s_os_pipe     = (uint64_t *)calloc(N_PIPE_S, sizeof(uint64_t));
    uint64_t *s_av_pipe     = (uint64_t *)calloc(N_PIPE_S, sizeof(uint64_t));
    uint64_t *s_av_pipe_b32 = (uint64_t *)calloc(N_PIPE_S, sizeof(uint64_t));

    for (size_t i = 0; i < N_PIPE_S; i++) {
        uint64_t t0 = av_now_ns();
        for (size_t b = 0; b < BATCH_PIPE; b++) {
            ssize_t w = write(pfd[1], tx, 64);
            ssize_t r = read(pfd[0], rx, 64);
            sink += (int64_t)(w + r + rx[0]);
        }
        uint64_t t1 = av_now_ns();
        s_os_pipe[i] = ((t1 - t0) * 1000ULL) / BATCH_PIPE;

        t0 = av_now_ns();
        for (size_t b = 0; b < BATCH_PIPE; b++) {
            int64_t rw = 0, rr = 0;
            av_syscall_dispatch(v, tid_a, AV_SYS_PIPE_WRITE, av_pipe_id, vh_tx, 64, 0, &rw);
            av_syscall_dispatch(v, tid_a, AV_SYS_PIPE_READ,  av_pipe_id, vh_rx, 64, 0, &rr);
            sink += rw + rr + rx_vbytes[0];
        }
        t1 = av_now_ns();
        s_av_pipe[i] = ((t1 - t0) * 1000ULL) / BATCH_PIPE;

        t0 = av_now_ns();
        uint32_t p_done = 0;
        av_syscall_batch(v, tid_a, sqe_pipe, cqe_pipe, 64u, &p_done);
        t1 = av_now_ns();
        sink += cqe_pipe[63].ret + rx_vbytes[0];
        s_av_pipe_b32[i] = ((t1 - t0) * 1000ULL) / 32ULL;
    }
    close(pfd[0]); close(pfd[1]);
    LatencyStats st_os_pipe     = compute_stats_ps(s_os_pipe, N_PIPE_S);
    LatencyStats st_av_pipe     = compute_stats_ps(s_av_pipe, N_PIPE_S);
    LatencyStats st_av_pipe_b32 = compute_stats_ps(s_av_pipe_b32, N_PIPE_S);

    /* 3C. Capability-Pure VFS open+read64 (2-op) vs Fused VFS_PREAD_PATH (1-op) vs Batch32 */
    const char *tmp_path = "/tmp/aufheber_visor_v4_vfs_probe.bin";
    int tmp_fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (tmp_fd >= 0) { ssize_t _w = write(tmp_fd, tx, 64); (void)_w; close(tmp_fd); }
    uint32_t av_fd = 0;
    av_vfs_create_file(v, tid_a, vfs_path, tx, 64, &av_fd);

    AvSqe sqe_vfs[32];
    AvCqe cqe_vfs[32];
    memset(sqe_vfs, 0, sizeof(sqe_vfs));
    for (uint32_t j = 0; j < 32u; j++) {
        sqe_vfs[j].sysno = AV_SYS_VFS_PREAD_PATH;
        sqe_vfs[j].a0    = vh_path;
        sqe_vfs[j].a1    = vfs_path_len;
        sqe_vfs[j].a2    = vh_rx;
        sqe_vfs[j].a3    = 64;
    }

    const size_t N_VFS_S = 1000;
    const size_t BATCH_VFS = 20;
    uint64_t *s_os_vfs      = (uint64_t *)calloc(N_VFS_S, sizeof(uint64_t));
    uint64_t *s_av_vfs      = (uint64_t *)calloc(N_VFS_S, sizeof(uint64_t));
    uint64_t *s_av_vfs_fuse = (uint64_t *)calloc(N_VFS_S, sizeof(uint64_t));
    uint64_t *s_av_vfs_b32  = (uint64_t *)calloc(N_VFS_S, sizeof(uint64_t));

    for (size_t i = 0; i < N_VFS_S; i++) {
        uint64_t t0 = av_now_ns();
        for (size_t b = 0; b < BATCH_VFS; b++) {
            int fd = open(tmp_path, O_RDONLY);
            ssize_t r = (fd >= 0) ? read(fd, rx, 64) : 0;
            if (fd >= 0) close(fd);
            sink += (int64_t)(r + rx[0]);
        }
        uint64_t t1 = av_now_ns();
        s_os_vfs[i] = ((t1 - t0) * 1000ULL) / BATCH_VFS;

        t0 = av_now_ns();
        for (size_t b = 0; b < BATCH_VFS; b++) {
            int64_t ofd = 0, rr = 0;
            av_syscall_dispatch(v, tid_a, AV_SYS_VFS_OPEN, vh_path, vfs_path_len, 0, 0, &ofd);
            av_syscall_dispatch(v, tid_a, AV_SYS_VFS_READ, (uint64_t)ofd, vh_rx, 64, 0, &rr);
            sink += rr + rx_vbytes[0];
        }
        t1 = av_now_ns();
        s_av_vfs[i] = ((t1 - t0) * 1000ULL) / BATCH_VFS;

        t0 = av_now_ns();
        for (size_t b = 0; b < BATCH_VFS; b++) {
            int64_t rr = 0;
            av_syscall_dispatch(v, tid_a, AV_SYS_VFS_PREAD_PATH, vh_path, vfs_path_len, vh_rx, 64, &rr);
            sink += rr + rx_vbytes[0];
        }
        t1 = av_now_ns();
        s_av_vfs_fuse[i] = ((t1 - t0) * 1000ULL) / BATCH_VFS;

        t0 = av_now_ns();
        uint32_t v_done = 0;
        av_syscall_batch(v, tid_a, sqe_vfs, cqe_vfs, 32u, &v_done);
        t1 = av_now_ns();
        sink += cqe_vfs[31].ret + rx_vbytes[0];
        s_av_vfs_b32[i] = ((t1 - t0) * 1000ULL) / 32ULL;
    }
    unlink(tmp_path);
    LatencyStats st_os_vfs      = compute_stats_ps(s_os_vfs, N_VFS_S);
    LatencyStats st_av_vfs      = compute_stats_ps(s_av_vfs, N_VFS_S);
    LatencyStats st_av_vfs_fuse = compute_stats_ps(s_av_vfs_fuse, N_VFS_S);
    LatencyStats st_av_vfs_b32  = compute_stats_ps(s_av_vfs_b32, N_VFS_S);

    /* 3D. OS fork+exit vs Cold Codelet Admission vs Cached Codelet Re-Admission O(1) Hit */
    const size_t N_FORK = 100;
    uint64_t *s_os_fork = (uint64_t *)calloc(N_FORK, sizeof(uint64_t));
    uint64_t *s_av_cold = (uint64_t *)calloc(N_FORK, sizeof(uint64_t));
    uint64_t *s_av_warm = (uint64_t *)calloc(N_FORK, sizeof(uint64_t));

    for (size_t i = 0; i < N_FORK; i++) {
        uint64_t t0 = av_now_ns();
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        int wstatus = 0;
        if (pid > 0) {
            while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
        }
        uint64_t t1 = av_now_ns();
        s_os_fork[i] = (t1 - t0) * 1000ULL;

        pthread_mutex_lock(&v->ctrl_lock);
        if (v->builds[5][0].valid) {
            if (alkahest_seal_release(&v->builds[5][0].sealed) == -EPERM) {
                atomic_fetch_add_explicit(&v->mseal_vmas_retained, 1ULL, memory_order_relaxed);
            }
            v->builds[5][0].valid = false;
        }
        v->n_receipts = 0;
        v->receipt_cursor = 0;
        for (uint32_t b = 0; b < AV_RECEIPT_BUCKETS; b++) v->receipt_buckets[b] = -1;
        pthread_mutex_unlock(&v->ctrl_lock);

        t0 = av_now_ns();
        av_cap_admit_build(v, tid_a, 5, 0, "cold_cap", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_dad, NULL, NULL);
        t1 = av_now_ns();
        s_av_cold[i] = (t1 - t0) * 1000ULL;

        t0 = av_now_ns();
        av_cap_admit_build(v, tid_a, 5, 0, "cold_cap", STUB_SVC_BUILD_A, sizeof(STUB_SVC_BUILD_A), &ct, &env_dad, NULL, NULL);
        t1 = av_now_ns();
        s_av_warm[i] = (t1 - t0) * 1000ULL;
    }
    LatencyStats st_os_fork = compute_stats_ps(s_os_fork, N_FORK);
    LatencyStats st_av_cold = compute_stats_ps(s_av_cold, N_FORK);
    LatencyStats st_av_warm = compute_stats_ps(s_av_warm, N_FORK);

    /* Final end-of-run atomic audit verification snapshot (guarantees retained + dropped == total) */
    uint32_t audit_events_final = 0;
    uint8_t audit_head_final[32] = {0};
    AvStatus s_aud_final = av_audit_chain_verify(v, &audit_events_final, audit_head_final);
    pthread_mutex_lock(&v->ctrl_lock);
    uint64_t audit_total_final   = v->audit_total_events;
    uint64_t audit_dropped_final = atomic_load_explicit(&v->audit_dropped, memory_order_acquire);
    pthread_mutex_unlock(&v->ctrl_lock);
    bool audit_accounting_exact = (s_aud_final == AV_OK &&
                                   ((uint64_t)audit_events_final + audit_dropped_final == audit_total_final));
    uint64_t mseal_retained = atomic_load_explicit(&v->mseal_vmas_retained, memory_order_acquire);

    /* =====================================================================
     * PART 4: Live OS Memory Footprint & Residency Audit
     * ===================================================================== */
    AvMemoryAudit mem = av_audit_memory_footprint();
    struct stat bin_st;
    uint64_t self_elf_bytes = 0;
    if (stat(argv[0], &bin_st) == 0) self_elf_bytes = (uint64_t)bin_st.st_size;

    double sp_getpid       = (st_av_pid.p50_ns > 0.0) ? (st_os_pid.p50_ns / st_av_pid.p50_ns) : 0.0;
    double sp_getpid_b64   = (st_av_pid_b64.p50_ns > 0.0) ? (st_os_pid.p50_ns / st_av_pid_b64.p50_ns) : 0.0;
    double sp_pipe         = (st_av_pipe.p50_ns > 0.0) ? (st_os_pipe.p50_ns / st_av_pipe.p50_ns) : 0.0;
    double sp_pipe_b32     = (st_av_pipe_b32.p50_ns > 0.0) ? (st_os_pipe.p50_ns / st_av_pipe_b32.p50_ns) : 0.0;
    double sp_vfs          = (st_av_vfs.p50_ns > 0.0) ? (st_os_vfs.p50_ns / st_av_vfs.p50_ns) : 0.0;
    double sp_vfs_fuse     = (st_av_vfs_fuse.p50_ns > 0.0) ? (st_os_vfs.p50_ns / st_av_vfs_fuse.p50_ns) : 0.0;
    double sp_vfs_b32      = (st_av_vfs_b32.p50_ns > 0.0) ? (st_os_vfs.p50_ns / st_av_vfs_b32.p50_ns) : 0.0;
    double sp_warm_vs_fork = (st_av_warm.p50_ns > 0.0) ? (st_os_fork.p50_ns / st_av_warm.p50_ns) : 0.0;

    printf("\n--- Live Head-to-Head Results (v4.1.0, %s) ---\n", epistemic_tag);
    printf("Syscall getpid  : OS=%.2f ns | AV4.1 single=%.2f ns (%.1fx) | AV4.1 batch64=%.2f ns/op (%.1fx vs OS)\n",
           st_os_pid.p50_ns, st_av_pid.p50_ns, sp_getpid, st_av_pid_b64.p50_ns, sp_getpid_b64);
    printf("Cap Execution   : AV4.1 single=%.2f ns | AV4.1 batch64=%.2f ns/op\n",
           st_av_cap.p50_ns, st_av_cap_b64.p50_ns);
    printf("Pipe 64B RT     : OS=%.2f ns | AV4.1 single=%.2f ns (%.1fx) | AV4.1 batch32=%.2f ns/op (%.1fx vs OS)\n",
           st_os_pipe.p50_ns, st_av_pipe.p50_ns, sp_pipe, st_av_pipe_b32.p50_ns, sp_pipe_b32);
    printf("VFS open+read64 : OS=%.2f ns | AV4.1 2-op=%.2f ns (%.1fx) | AV4.1 fused=%.2f ns (%.1fx) | AV4.1 batch32=%.2f ns/op (%.1fx)\n",
           st_os_vfs.p50_ns, st_av_vfs.p50_ns, sp_vfs,
           st_av_vfs_fuse.p50_ns, sp_vfs_fuse, st_av_vfs_b32.p50_ns, sp_vfs_b32);
    printf("Admission (p50) : OS fork=%.1f us | AV4.1 Cold Admit=%.1f us | AV4.1 Cached Re-Admit O(1)=%.3f us (%.1fx vs fork)\n",
           st_os_fork.p50_ns * 1e-3, st_av_cold.p50_ns * 1e-3, st_av_warm.p50_ns * 1e-3, sp_warm_vs_fork);
    printf("End-of-Run Audit: retained=%u + dropped=%llu == total=%llu (%s) | mseal_vmas_retained=%llu | tier3_pku=%d\n",
           audit_events_final, (unsigned long long)audit_dropped_final, (unsigned long long)audit_total_final,
           audit_accounting_exact ? "EXACT_PASS" : "MISMATCH",
           (unsigned long long)mseal_retained, tier3_pku_ok ? 1 : 0);
    printf("Memory Audit    : Baseline1T=%llu KiB (%.2f MiB) | Post-MT VmRSS=%llu KiB (%.2f MiB) | VmHWM=%llu KiB | ELF=%llu B (%.1f KiB)\n",
           (unsigned long long)mem_single_thread.vm_rss_kib, (double)mem_single_thread.vm_rss_kib / 1024.0,
           (unsigned long long)mem.vm_rss_kib, (double)mem.vm_rss_kib / 1024.0,
           (unsigned long long)mem.vm_hwm_kib,
           (unsigned long long)self_elf_bytes, (double)self_elf_bytes / 1024.0);

    FILE *jf = fopen(json_out, "w");
    if (jf) {
        fprintf(jf, "{\n");
        fprintf(jf, "  \"version\": \"4.1.0\",\n");
        fprintf(jf, "  \"host_kernel\": \"%s %s %s\",\n", un.sysname, un.release, un.machine);
        fprintf(jf, "  \"epistemic_tag\": \"%s\",\n", epistemic_tag);
        fprintf(jf, "  \"posture_tag\": \"%s\",\n", v->posture.posture_tag);
        fprintf(jf, "  \"kernel_posture\": {\n");
        fprintf(jf, "    \"observed_seals_hex\": \"0x%02x\",\n", v->posture.observed_seals_hex);
        fprintf(jf, "    \"mfd_exec_supported\": %s,\n", v->posture.mfd_exec_flag_supported ? "true" : "false");
        fprintf(jf, "    \"f_seal_exec_supported\": %s,\n", v->posture.f_seal_exec_supported ? "true" : "false");
        fprintf(jf, "    \"mseal_supported\": %s,\n", v->posture.mseal_supported ? "true" : "false");
        fprintf(jf, "    \"mseal_errno\": %d,\n", v->posture.mseal_errno);
        fprintf(jf, "    \"mseal_vmas_retained\": %llu,\n", (unsigned long long)mseal_retained);
        fprintf(jf, "    \"mdwe_supported\": %s,\n", v->posture.mdwe_supported ? "true" : "false");
        fprintf(jf, "    \"mdwe_errno\": %d,\n", v->posture.mdwe_errno);
        fprintf(jf, "    \"mdwe_enforced_in_process\": %s,\n", v->posture.mdwe_enforced_in_process ? "true" : "false");
        fprintf(jf, "    \"cpuid_pku\": %s,\n", v->hw_iso.cpuid_pku ? "true" : "false");
        fprintf(jf, "    \"cpuid_ospke\": %s,\n", v->hw_iso.cpuid_ospke ? "true" : "false");
        fprintf(jf, "    \"cpuid_sha_ni\": %s,\n", v->hw_iso.cpuid_sha_ni ? "true" : "false");
        fprintf(jf, "    \"cpuid_avx2\": %s,\n", v->hw_iso.cpuid_avx2 ? "true" : "false");
        fprintf(jf, "    \"cpuid_rdtscp\": %s,\n", v->hw_iso.cpuid_rdtscp ? "true" : "false");
        fprintf(jf, "    \"hw_iso_status\": \"%s\",\n", v->hw_iso.status_tag);
        fprintf(jf, "    \"tier2_mmu_segv_verified\": %s,\n", tier2_mmu_ok ? "true" : "false");
        fprintf(jf, "    \"tier3_pku_segv_verified\": %s,\n", tier3_pku_ok ? "true" : "false");
        fprintf(jf, "    \"crypto_selftest_ok\": %s\n", v->crypto_selftest_ok ? "true" : "false");
        fprintf(jf, "  },\n");
        fprintf(jf, "  \"redteam\": {\n");
        fprintf(jf, "    \"passed\": %d,\n", rt_total_pass);
        fprintf(jf, "    \"total\": %d,\n", (int)N_RT);
        fprintf(jf, "    \"cases\": {\n");
        for (int i = 0; i < N_RT; i++) {
            fprintf(jf, "      \"%s\": %s%s\n", rt_names[i], rt_pass[i] ? "true" : "false", (i < N_RT - 1) ? "," : "");
        }
        fprintf(jf, "    }\n");
        fprintf(jf, "  },\n");
        fprintf(jf, "  \"dudect_timing\": {\n");
        print_dudect_json(jf, "leaky_memcmp_control", d_leaky, true);
        print_dudect_json(jf, "av_ct_eq_256b", d_ct, true);
        print_dudect_json(jf, "av_receipt_verify_ed25519", d_receipt, true);
        print_dudect_json(jf, "av_ed25519_sign_secret_key", d_sign, false);
        fprintf(jf, "  },\n");
        fprintf(jf, "  \"audit_chain\": {\n");
        fprintf(jf, "    \"verified\": %s,\n", audit_accounting_exact ? "true" : "false");
        fprintf(jf, "    \"retained_events\": %u,\n", audit_events_final);
        fprintf(jf, "    \"total_events\": %llu,\n", (unsigned long long)audit_total_final);
        fprintf(jf, "    \"dropped_events\": %llu,\n", (unsigned long long)audit_dropped_final);
        fprintf(jf, "    \"head_sha256_prefix\": \"%02x%02x%02x%02x%02x%02x%02x%02x\"\n",
                audit_head_final[0], audit_head_final[1], audit_head_final[2], audit_head_final[3],
                audit_head_final[4], audit_head_final[5], audit_head_final[6], audit_head_final[7]);
        fprintf(jf, "  },\n");
        fprintf(jf, "  \"dad_live_swap\": {\n");
        fprintf(jf, "    \"n_swaps\": %zu,\n", N_SWAPS);
        fprintf(jf, "    \"verified_mismatches\": %llu,\n", (unsigned long long)dad_mismatches);
        fprintf(jf, "    \"positive_glitch_control_mismatches\": %llu,\n", (unsigned long long)glitch_mismatches);
        fprintf(jf, "    \"positive_glitch_control_trials\": 100,\n");
        fprintf(jf, "    \"mean_ns\": %.3f,\n", dad_stats.mean_ns);
        fprintf(jf, "    \"p50_ns\": %.3f,\n", dad_stats.p50_ns);
        fprintf(jf, "    \"p95_ns\": %.3f,\n", dad_stats.p95_ns);
        fprintf(jf, "    \"p99_ns\": %.3f\n", dad_stats.p99_ns);
        fprintf(jf, "  },\n");
        fprintf(jf, "  \"mt_contention_stress\": {\n");
        fprintf(jf, "    \"threads_exec\": 3,\n");
        fprintf(jf, "    \"threads_swapper\": 1,\n");
        fprintf(jf, "    \"total_exec_ops\": %llu,\n", (unsigned long long)mt_ok_ops);
        fprintf(jf, "    \"error_ops\": %llu,\n", (unsigned long long)mt_err_ops);
        fprintf(jf, "    \"concurrent_swaps\": %llu,\n", (unsigned long long)mt_swaps);
        fprintf(jf, "    \"expected_c0\": 150000,\n");
        fprintf(jf, "    \"observed_c0\": %lld,\n", (long long)mt_final_c0);
        fprintf(jf, "    \"expected_c1\": 1,\n");
        fprintf(jf, "    \"observed_c1\": %lld,\n", (long long)mt_final_c1);
        fprintf(jf, "    \"corruptions\": %lld,\n", (long long)((mt_final_c0 == 150000LL && mt_final_c1 == 1LL) ? 0LL : 1LL));
        fprintf(jf, "    \"wall_ms\": %.3f,\n", (double)(mt_t1 - mt_t0) * 1e-6);
        fprintf(jf, "    \"exact_pass\": %s\n", mt_exact_pass ? "true" : "false");
        fprintf(jf, "  },\n");
        fprintf(jf, "  \"benchmarks_ns\": {\n");
        print_stat_json(jf, "os_getpid",           st_os_pid,      BATCH_SYS,  true);
        print_stat_json(jf, "av_getpid",           st_av_pid,      BATCH_SYS,  true);
        print_stat_json(jf, "av_getpid_batch64",   st_av_pid_b64,  RING_B64,   true);
        print_stat_json(jf, "av_exec_cap",         st_av_cap,      BATCH_SYS,  true);
        print_stat_json(jf, "av_exec_cap_batch64", st_av_cap_b64,  RING_B64,   true);
        print_stat_json(jf, "os_pipe_64b",         st_os_pipe,     BATCH_PIPE, true);
        print_stat_json(jf, "av_pipe_64b",         st_av_pipe,     BATCH_PIPE, true);
        print_stat_json(jf, "av_pipe_64b_batch32", st_av_pipe_b32, 32u,        true);
        print_stat_json(jf, "os_vfs_open_read64",  st_os_vfs,      BATCH_VFS,  true);
        print_stat_json(jf, "av_vfs_open_read64",  st_av_vfs,      BATCH_VFS,  true);
        print_stat_json(jf, "av_vfs_pread_path64", st_av_vfs_fuse, BATCH_VFS,  true);
        print_stat_json(jf, "av_vfs_pread_batch32",st_av_vfs_b32,  32u,        true);
        print_stat_json(jf, "os_fork_exit",        st_os_fork,     0,          true);
        print_stat_json(jf, "av_cold_admit",       st_av_cold,     0,          true);
        print_stat_json(jf, "av_warm_receipt",     st_av_warm,     0,          true);
        print_stat_json(jf, "av_cached_readmit",   st_av_warm,     0,          false);
        fprintf(jf, "  },\n");
        fprintf(jf, "  \"speedups_live_p50\": {\n");
        fprintf(jf, "    \"getpid_vs_os\": %.3f,\n", sp_getpid);
        fprintf(jf, "    \"getpid_batch64_vs_os\": %.3f,\n", sp_getpid_b64);
        fprintf(jf, "    \"pipe_64b_vs_os\": %.3f,\n", sp_pipe);
        fprintf(jf, "    \"pipe_64b_batch32_vs_os\": %.3f,\n", sp_pipe_b32);
        fprintf(jf, "    \"vfs_open_read64_vs_os\": %.3f,\n", sp_vfs);
        fprintf(jf, "    \"vfs_pread_path64_vs_os\": %.3f,\n", sp_vfs_fuse);
        fprintf(jf, "    \"vfs_pread_batch32_vs_os\": %.3f,\n", sp_vfs_b32);
        fprintf(jf, "    \"cached_readmit_vs_fork\": %.3f,\n", sp_warm_vs_fork);
        fprintf(jf, "    \"warm_receipt_vs_fork\": %.3f\n", sp_warm_vs_fork);
        fprintf(jf, "  },\n");
        fprintf(jf, "  \"memory_footprint\": {\n");
        fprintf(jf, "    \"baseline_1t_vm_rss_kib\": %llu,\n", (unsigned long long)mem_single_thread.vm_rss_kib);
        fprintf(jf, "    \"vm_rss_kib\": %llu,\n", (unsigned long long)mem.vm_rss_kib);
        fprintf(jf, "    \"vm_hwm_kib\": %llu,\n", (unsigned long long)mem.vm_hwm_kib);
        fprintf(jf, "    \"vm_size_kib\": %llu,\n", (unsigned long long)mem.vm_size_kib);
        fprintf(jf, "    \"vm_data_kib\": %llu,\n", (unsigned long long)mem.vm_data_kib);
        fprintf(jf, "    \"vm_stk_kib\": %llu,\n", (unsigned long long)mem.vm_stk_kib);
        fprintf(jf, "    \"threads\": %u,\n", mem.threads);
        fprintf(jf, "    \"self_elf_bytes\": %llu\n", (unsigned long long)self_elf_bytes);
        fprintf(jf, "  },\n");
        fprintf(jf, "  \"sink_checksum\": %lld\n", (long long)sink);
        fprintf(jf, "}\n");
        fclose(jf);
        printf("Saved verified telemetry -> %s\n", json_out);
    }

    av_voucher_unpin_handle(v, &pin_rx);
    av_voucher_unpin_handle(v, &pin_q4);
    av_voucher_unpin_handle(v, &pin_s36);
    av_voucher_unpin_handle(v, &pin_beta);
    av_voucher_unpin_handle(v, &pin_dad);

    free(swap_ps); free(s_os_getpid); free(s_av_getpid); free(s_av_pid_b64);
    free(s_av_cap); free(s_av_cap_b64);
    free(s_os_pipe); free(s_av_pipe); free(s_av_pipe_b32);
    free(s_os_vfs); free(s_av_vfs); free(s_av_vfs_fuse); free(s_av_vfs_b32);
    free(s_os_fork); free(s_av_cold); free(s_av_warm);
    av_visor_destroy(v);
    free(visor_ptr);

    return (rt_total_pass == N_RT && s_aud_post == AV_OK && audit_accounting_exact &&
            dad_mismatches == 0 && glitch_mismatches == 100 && mt_exact_pass) ? 0 : 10;
}
