/* alkahest_seal.h — Integrateable Kernel-Immutable Sealing & MDWE Library
 * Authors: Marceline Henseler & Argon
 * Stack Integration: Shared between Alkahest (Gen-4 / RC-7) and Sol x Stella (STRICT_0x2F_MSEAL + PKU)
 *
 * Provides:
 *   1. Kernel capability probe: MFD_EXEC / F_SEAL_EXEC (0x2F), mseal(2), PR_SET_MDWE, CPUID PKU/OSPKE.
 *   2. Seal-Before-Verify RX admission: copies raw bytes into memfd, applies 0x2F seals FIRST
 *      (closing TOCTOU), runs caller's verifier callback on a PROT_READ mapping of the sealed fd,
 *      then maps PROT_READ|PROT_EXEC and locks the VMA with mseal(2).
 *   3. Arena immutable locking: mprotect(PROT_READ) + mseal(2) on stub page (0x0000), const pool
 *      (0x2000..0x3FFF), and optional PROT_NONE guard slab.
 *   4. Worker process PR_SET_MDWE (PR_MDWE_REFUSE_EXEC_GAIN) lock.
 */
#ifndef ALKAHEST_SEAL_H
#define ALKAHEST_SEAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct AlkahestKernelPosture {
    bool     f_seal_exec_supported;    /* 0x2F (SHRINK|GROW|WRITE|SEAL|EXEC) verified */
    bool     mfd_exec_flag_supported;  /* MFD_EXEC (0x0010) supported by memfd_create */
    bool     mseal_supported;          /* SYS_mseal (462) returned 0 and blocked mprotect/munmap */
    bool     mdwe_supported;           /* PR_SET_MDWE (65) supported */
    bool     cpuid_pku;                /* CPUID(7,0).ECX bit 3 */
    bool     cpuid_ospke;              /* CPUID(7,0).ECX bit 4 (OS-enabled PKRU) */
    int      observed_seals_hex;       /* Actual F_GET_SEALS bitmask */
    int      mseal_errno;              /* 0 if supported, else errno (e.g., ENOSYS=38 on gVisor) */
    int      mdwe_errno;               /* 0 if supported, else errno */
    bool     mdwe_enforced_in_process; /* true if PR_SET_MDWE was activated in this process */
    char     posture_tag[64];          /* e.g. STRICT_0x2F_MSEAL_MDWE or DEV_COMPAT_0x2F */
} AlkahestKernelPosture;

/* Verifier callback signature for Seal-Before-Verify (invoked ONLY on sealed PROT_READ bytes).
 * Returns 0 on admission pass, non-zero error code on reject. */
typedef int (*AlkahestVerifyFn)(const uint8_t *sealed_ro_bytes, uint32_t code_len,
                                void *ctx, const char **out_reason);

typedef struct AlkahestSealedCode {
    bool     admitted;
    int      verify_status;
    int      memfd;
    void    *rx_addr;
    size_t   map_len;
    uint32_t code_len;
    int      seals_verified;
    bool     f_seal_exec_applied;
    bool     mseal_applied;
    int      mseal_errno;
    uint64_t fnv64_digest;
    char     diag[256];
} AlkahestSealedCode;

typedef struct AlkahestArenaLockResult {
    bool stub_ro_ok;
    bool stub_msealed;
    bool const_ro_ok;
    bool const_msealed;
    bool guard_msealed;
    int  last_errno;
} AlkahestArenaLockResult;

/* Probe live kernel support for F_SEAL_EXEC, mseal(2), PR_SET_MDWE, and CPUID PKU/OSPKE.
 * Does NOT enable MDWE on the caller process (probes MDWE safely inside a short-lived fork). */
AlkahestKernelPosture alkahest_seal_probe_kernel(void);

/* Seal-Before-Verify admission:
 *   1. Allocate memfd (MFD_ALLOW_SEALING | MFD_EXEC if supported, else MFD_ALLOW_SEALING).
 *   2. Pad page with 0xCC (INT3), copy raw bytes, unmap RW view.
 *   3. Apply F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE|(F_SEAL_EXEC)|F_SEAL_SEAL BEFORE verifying.
 *   4. Map PROT_READ, invoke verify_fn on the immutable sealed bytes, unmap RO view.
 *   5. If verify_fn == 0, map PROT_READ|PROT_EXEC and call mseal(2) on the RX VMA.
 * If require_strict_mseal == true and mseal(2) fails, admission fails closed. */
AlkahestSealedCode alkahest_seal_admit_rx(const char *label,
                                          const uint8_t *raw_bytes,
                                          uint32_t code_len,
                                          AlkahestVerifyFn verify_fn,
                                          void *verify_ctx,
                                          bool require_strict_mseal);

/* Lock immutable regions of an Alkahest 4 GiB arena:
 *   - stub_page  ([base + 0x0000, +0x1000)) -> PROT_READ + mseal(2)
 *   - const_pool ([base + 0x2000, +0x4000)) -> PROT_READ + mseal(2)
 *   - optional guard_region ([guard_start, +guard_len)) -> mseal(2) while PROT_NONE */
AlkahestArenaLockResult alkahest_seal_lock_arena_immutable(uint8_t *arena_base,
                                                           size_t stub_len,
                                                           size_t const_off,
                                                           size_t const_len,
                                                           void *guard_start,
                                                           size_t guard_len);

/* Enable PR_SET_MDWE (PR_MDWE_REFUSE_EXEC_GAIN) irreversibly on the current process.
 * Returns 0 on success, or -errno if unsupported by kernel. */
int alkahest_seal_enable_mdwe(void);

/* Query current process MDWE flags via PR_GET_MDWE (>= 0 on success, -errno on error). */
int alkahest_seal_get_mdwe(void);

/* Release an unsealed mapping (NOTE: if mseal_applied == true, munmap intentionally fails with EPERM!). */
int alkahest_seal_release(AlkahestSealedCode *sc);

#ifdef __cplusplus
}
#endif

#endif /* ALKAHEST_SEAL_H */
