# AUFHEBER-VISOR Security & Concurrency Audit Log (`SEC-01`–`SEC-36`)

This document tracks every vulnerability, concurrency race, and hardening gap identified across internal adversarial red-team audits of AUFHEBER-VISOR (`v1.0.0` through `v4.0.0`), along with its root-cause fix, formal invariant (where applicable), and automated regression test in `src/aufheber_visor_bench.c`.

---

## Round 3 Deep Security & Concurrency Audit (`v3.0.0` -> `v4.0.0`, `SEC-23`–`SEC-36`)

All 14 findings below were discovered by line-by-line adversarial code audit of `v3.0.0` and remediated at root cause in `v4.0.0`:

| ID | Severity | Component | Vulnerability / Root Cause | Root-Cause Fix (`v4.0.0`) | Regression / Proof |
|---|---|---|---|---|---|
| **SEC-23** | Critical | `stella_v5_verifier.c` | Unguarded `IDIV` (`0xF7 /7`) allowed verified guest code to divide by `0` or compute `INT64_MIN / -1`, raising an unhandled `#DE` (`SIGFPE`) and crashing the host hypervisor process. | Banned `0xF7 /7` (`IDIV`) in the Stella v5 SFI verifier; fails closed with `V5_ERR_FORBIDDEN_OPCODE`. | `RT-37` |
| **SEC-24** | Critical | `aufheber_visor.c` | `av_cap_admit_build` verified code against `StellaV5Contract` (`n_slices`, `slice_cap_bytes`, `n_dicts`) without checking that runtime `SolV5CapEnv` actually provided non-NULL backing buffers with `len <= cap` and `cap * elem_size >= slice_cap_bytes`. | Added `av_validate_env_against_contract()` checking every declared slice/dict (overflow-safe) and stored `AvAdmittedBuild.contract`; rejects mismatches with `AV_ERR_CONTRACT_MISMATCH`. | `RT-38`, Formal `T12` |
| **SEC-25** | Critical | `aufheber_visor.c` | Concurrent `av_voucher_alloc` scanned slots without mutual exclusion (TOCTOU double-allocation), and `av_voucher_free` called `munmap` immediately while concurrent `read`/`write`/pipe/VFS calls still held pointers (Use-After-Free). | Serialized slot allocation under `ctrl_lock`; added lock-free `active_ops` reference pinning (`av_voucher_pin_fast`/`av_voucher_unpin`) and atomic `AV_VMETA_DRAINING` bit so `av_voucher_free` waits for all active readers/writers to drain before `munmap`. | `RT-46` |
| **SEC-26** | Critical | `aufheber_visor.c` | Concurrent `av_tenant_quarantine`, `AV_SYS_EXEC_CAP`, and `av_cap_live_swap_dad` raced on non-atomic slot/bridge fields (`rights_mask`, `in_use`, `is_stateful`, `generation`), and calling `av_fuse_record_fault` under locks risked deadlock. | Enforced strict lock hierarchy `ctrl_lock -> av_slot_lock_exclusive`; promoted slot fields to `_Atomic`; ensured `av_fuse_record_fault` is never called while holding any lock; serialized bridge admission/release under `ctrl_lock`. | `RT-48` |
| **SEC-27** | High | `aufheber_visor.c` | SHA-256 audit chain, O(1) receipt hash buckets, and tenant/pipe/VFS tables lacked synchronization; DAD swaps stopped logging after 32 swaps and silently dropped entries beyond `AV_AUDIT_LOG_CAP`. | Protected all control-plane tables and audit/receipt writes with `ctrl_lock`; removed the `< 32` swap cutoff; tracked `audit_total_events` and `_Atomic audit_dropped` while keeping `av_audit_chain_verify` thread-safe and intact across overflow. | `RT-33`, `RT-43` |
| **SEC-28** | High | `aufheber_visor.c` | `AV_SYS_EXEC_CAP_BATCH` truncated 64-bit `a2` (`iters`) to `uint32_t` before range checking and applied `AV_MAX_FUEL_BUDGET` per iteration rather than cumulatively (`4,096×` CPU DoS amplification). | Validated full 64-bit `a2` in `[1..4096]` without truncation and enforced `fuel <= AV_MAX_FUEL_BUDGET / iters` before execution. | `RT-39`, Formal `T11` |
| **SEC-29** | High | `aufheber_visor.c` | `av_vfs_create_file` allowed duplicate paths per tenant (path shadowing) and `initial_data == NULL && len > 0`; `AV_SYS_VFS_READ` returned `AV_OK, 0` past EOF before validating `dst_vh`; `size_bytes`/`mtime_ns` were non-atomic. | Rejected duplicate paths (`AV_ERR_ALREADY_EXISTS`) and `NULL` with `len > 0`; validated `dst_vh` prior to EOF short-circuit; promoted `size_bytes`/`mtime_ns` to `_Atomic` with per-file `io_lock`. | `RT-40` |
| **SEC-30** | High | `aufheber_visor.c` | Lock-free SPSC pipe assumption broke when two threads in the same tenant concurrently wrote or read the same pipe (`head`/`tail` corruption and torn frames). | Added cache-line-separated producer/consumer spinlocks (`prod_lock`, `cons_lock`) on `AvPipeMeta` preserving zero contention for SPSC while guaranteeing race-free MPMC. | `RT-30`, `RT-47` |
| **SEC-31** | Medium | `aufheber_visor.c` | `av_verify_tier2_mmu_fault` installed a process-global `SIGSEGV` handler and `sigsetjmp` buffer, racing with concurrent threads. | Isolated the `mprotect(PROT_NONE)` probe inside a `fork()` child with `SIG_DFL` `SIGSEGV` and `EINTR`-safe `waitpid` verification. | `RT-32` |
| **SEC-32** | Medium | `aufheber_visor.c` | `av_pku_wrpkru_gate` executed `rdpkru`/`wrpkru` unconditionally (`#UD`/`SIGILL` on non-OSPKE CPUs like AMD Zen 2) and discarded `saved_pkru`. | Added cached `CPUID.7.ECX` `PKU && OSPKE` check (fails closed returning `0` without invoking `fn` when hardware PKU is absent) and restored `saved_pkru` when `AV_PKRU_RESTORE_SAVED` is passed. | `RT-42` |
| **SEC-33** | Medium | `alkahest_seal.c` | Strict mode did not enforce `F_SEAL_EXEC` when `MFD_EXEC` was active; unbounded `code_len` could allocate huge `memfd` buffers prior to Stella rejection; `waitpid` lacked `EINTR` handling. | Added `64 KiB` code-size cap prior to `memfd_create`, enforced `F_SEAL_EXEC` in strict mode when supported, and wrapped `waitpid` in an `EINTR` retry loop. | `RT-44` |
| **SEC-34** | Low | `sol_crypto_ed25519_v5.c`, `aufheber_visor_nano.c`, `python/aufheber_visor.py` | Missing NULL guards and compiler-optimizable compare in `ns_ed25519_verify`; single-call partial `read`/`write` in freestanding nano binary; ctypes struct field typo (`cropped` vs `cropped_per_class`). | Added NULL guards and volatile diff accumulation in Ed25519 verify; looped `read`/`write` with `EINTR` retry in `aufheber_visor_nano.c`; fixed `cropped_per_class` in Python bindings. | `RT-44`, Python test |
| **SEC-35** | High | `aufheber_visor.c` | `av_syscall_batch` checked `fuse.tripped` only when an individual op returned an error, allowing an all-`AV_OK` batch to continue executing after another thread quarantined the tenant. | Checked `atomic_load(&t->fuse.tripped)` at the start of every batch step and marked remaining CQEs `AV_ERR_QUARANTINED`. | `RT-45`, Formal `T10` |
| **SEC-36** | Critical | `aufheber_visor.c` | Re-admitting active `build_idx == 1` unmapped `rx_addr` while `slot->entry_rx` still pointed to it (Use-After-Free code execution), and re-admitting standby `build_idx == 0` while `build_idx == 1` was active silently overwrote `active_build_idx` without a bridge. | Handled active-build replacement under `av_slot_lock_exclusive` (atomically updating `entry_rx` before releasing the old mapping) and preserved `active_build_idx` untouched when updating the standby build. | `RT-41` |

---

## Earlier Remediated Audit Rounds (`SEC-01`–`SEC-22`, `v1.0.0` -> `v3.0.0`)

### Round 2 (`v2.0.0` -> `v3.0.0`, `SEC-13`–`SEC-22`)
- **`SEC-13`:** Spectre-v1 speculative out-of-bounds table indexing -> branchless `av_nospec_index()` (`cmp+sbb+and`) + `lfence` barriers (`RT-27`, `T6`).
- **`SEC-14`:** Concurrent voucher revocation/quarantine race -> `_Atomic` voucher metadata/rights + `MADV_DONTNEED` physical page scrubbing (`RT-34`).
- **`SEC-15`:** Unbounded mid-batch execution after circuit-breaker trip -> batch ring early abort with `AV_ERR_QUARANTINED` tail fill (`RT-28`, `RT-29`, `T10`).
- **`SEC-16`:** O(N) linear receipt cache scan -> O(1) open-addressed hashed receipt index preserving tenant isolation (`RT-31`).
- **`SEC-17`:** Lack of tamper-evident event log -> SHA-256 hash-chained audit log (`RT-33`).
- **`SEC-18`:** Unverified constant-time crypto assumptions -> RDTSCP Dudect Welch t-test harness with calibrated leaky `memcmp` control (`RT-35`, `RT-36`).
- **`SEC-19`–`SEC-22`:** Multi-tier hardware isolation probe (`CPUID` PKU/OSPKE/RDTSCP), TIER2 MMU `PROT_NONE` verification, freestanding minimal binary audit, and bare-metal `SHA256SUMS.txt` manifest ordering fix.

### Round 1 (`v1.0.0` -> `v2.0.0`, `SEC-01`–`SEC-12`)
- **`SEC-01`:** Raw host pointers in syscall arguments -> capability-pure voucher handle ABI (`RT-15`).
- **`SEC-02`:** Cross-tenant capability slot hijack & shared warm receipt cache -> strict tenant ownership checks and tenant-scoped receipts (`RT-16`, `RT-17`).
- **`SEC-03`:** Concurrent swap/execution tearing -> 64-byte cache-line `AvCapSlot` atomic quiescent-drain RW lock (`T8`, 4T stress).
- **`SEC-04`:** Unauthorized voucher revoke/free -> caller tenant ownership verification + memory scrub on free (`RT-18`).
- **`SEC-05`:** 32-bit voucher offset overflow carrying into generation/tenant bits -> overflow-safe `av_handle_add_offset()` (`RT-19`, `T7`).
- **`SEC-06`:** Unprivileged DAD swap, unbridged swaps, and cross-tenant bridges -> `AV_RIGHT_PROMOTE` enforcement, fail-closed `AV_ERR_BRIDGE_REQUIRED`, and tenant-bound bridges (`RT-20`–`RT-22`).
- **`SEC-07`:** Guest tampering with pipe ring backing memory -> `kernel_only` guard-paged vouchers + bounds-checked VFS writes (`RT-23`).
- **`SEC-08`:** Non-cryptographic deterministic PRNG seed -> fail-closed `getrandom(2)` / `/dev/urandom` CSPRNG.
- **`SEC-09`:** Uninitialized struct padding altering contract hashes -> deterministic canonical serialization before SHA-256 (`RT-24`).
- **`SEC-10`:** Secret leakage on teardown -> volatile-barrier zeroing of `ed25519_seed`.
- **`SEC-11`:** Unbounded/negative fuel budgets -> strict `[1, AV_MAX_FUEL_BUDGET]` bounds (`RT-25`).
- **`SEC-12`:** `decode_only_mode` verification bypass & ELF hardening -> fail-closed `decode_only_mode` rejection (`RT-26`), Full RELRO/`BIND_NOW`/NX/`-fvisibility=hidden`, and hermetic `third_party/aufheber_core/` vendoring.
