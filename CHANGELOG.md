# Changelog

All notable changes to **AUFHEBER-VISOR** follow Semantic Versioning.

## [4.1.0] - 2026-12-29 (Waterproofing Audit Remediation: `SEC-37`..`SEC-47`)

### Security, Isolation, Cryptographic & Formal Fixes (`SEC-37`..`SEC-47`)
- **`SEC-37` (Critical, Memory Safety):** Added explicit `SolV5Dict.slot_cap` and `StellaV5Contract.dict_slot_cap[V5_MAX_DICTS]`; rejected `slot_mask == UINT64_MAX` wraparound, non-power-of-two masks, and `slot_mask + 1 > slot_cap` (`RT-49`, Formal Theorem `T13`).
- **`SEC-38` (High, Hardware Isolation):** Wired real per-tenant Linux PKU (`pkey_alloc` / `pkey_mprotect` / `WRPKRU`+`LFENCE` guest domain entry isolating other tenants' pkeys while preserving host pkey 0) and added forked-child `av_verify_tier3_pku_fault(v, tenant_a, tenant_b)` checking `SEGV_PKUERR` (`RT-50`).
- **`SEC-39` (High, Live Update Integrity):** Stored `StellaV5Contract` in `AvAdmittedBridge`, validated both target and bridge contracts against `slot->state_env`, and added stack-first (4 KiB, 64 KiB heap fallback) writable-slice snapshot + atomic rollback whenever a DAD bridge traps or returns non-`SOL_V5_OK` (`RT-51`).
- **`SEC-40` (High, Capability Escalation):** Enforced voucher rights ceiling at `av_voucher_alloc()` — rejects `rights_mask == 0` (`AV_ERR_INVALID_ARG`) and any rights bit exceeding the tenant's active `rights_mask` (`AV_ERR_RIGHTS`, `RT-52`).
- **`SEC-41` (Critical, Use-After-Free):** Removed unpinned `av_voucher_get_ptr()` from the public ABI and replaced it with explicit lease-pinned `av_voucher_pin()` / `av_voucher_unpin_handle()`, blocking concurrent `av_voucher_free` until unpinned and failing closed on double-unpin (`RT-53`).
- **`SEC-42` (High, Host ASLR Non-Disclosure):** Added Stella v5 Pass-5 pointer-taint tracking (`V5_ERR_PTR_LEAK = 27`), rejecting direct and transitive leakage of host slice/dictionary/env/stack pointers into `SolV5CapEnv` outputs, partial stack spills, ALU operands, or `rax` at epilogue (`RT-54`).
- **`SEC-43` (Medium, Sealing Telemetry Integrity):** Separated kernel `PR_SET_MDWE` probe (`mdwe_supported`) from live in-process enforcement (`mdwe_enforced_in_process`), activating in-process `PR_SET_MDWE` only when `strict_baremetal = true`.
- **`SEC-44` (Medium, Kernel Sealing Lifecycle):** Added explicit `mseal_vmas_retained` counter for `mseal(2)`-locked VMAs that Linux forbids `munmap` from reclaiming, plus `0x3F -> 0x2F` fallback when `F_SEAL_FUTURE_WRITE` is unsupported.
- **`SEC-45` (Low, Teardown Hygiene):** Freed internal `kernel_only` pipe ring vouchers cleanly during `av_visor_destroy()`.
- **`SEC-46` (High, Cryptographic Hardening):** Added `ge_is_small_order()` in `ns_ed25519_verify()` to reject identity and order-2/4/8 torsion public keys/nonces, and added `av_dudect_audit_ed25519_sign()` to audit secret-key Ed25519 scalar multiplication under strict `|t| <= 4.5` (`RT-55`).
- **`SEC-47` (High, Fault Counter Saturation):** Replaced non-saturating atomic increment in `av_fuse_record_fault()` with `av_atomic_sat_inc_u32()` so fault counters at `UINT32_MAX` saturate instead of wrapping to `0` (`RT-56`, upgraded Formal Theorem `T5`).

### Formal Verification, CI Adjudication & Honest Scoping
- **`CI-08` (Critical, Concurrent Voucher Reclamation Race):** Caught by live Linux 7.0 Clang UBSan (`-fsanitize=pointer-overflow`) during `RT-46`: `av_voucher_free()` and `av_voucher_free_kernel_internal()` previously zeroed `vd->payload`/`vd->payload_len`/`vd->rights` before waiting for `active_ops == 0`. Deferred all field zeroing until after the quiescent `active_ops == 0` drain and upgraded the pin/drain Dekker pair to C11 `memory_order_seq_cst`.
- **Non-Tautological Formal Proofs (`13/13 PROVEN`, Z3 `13/13 unsat`):** Replaced tautological `T5` with exact 2-case saturating transition proof, upgraded `T10` to a 4-step unrolled batch-ring state machine (`k=0` pre-entry + mid-batch trip), upgraded `T12` to universally quantified slice indexing `i < len`, and added `T13` (`SEC-37` dictionary `slot_mask`/`slot_cap` safety).
- **Telemetry & Nomenclature Synchronization:** Labeled `aufheber_visor_nano` honestly as `aufheber_visor_nano_primitive_floor_probe`, labeled `av_warm_receipt` honestly as O(1) cached re-admission (`av_cached_readmit`), added end-of-run atomic audit conservation assertions (`retained + dropped == total`), and bumped ABI to `0x040100` (`33` `AV_API`-only `av_*` symbols).

## [4.0.1] - 2026-12-29 (Post-Publish CI & Concurrency Hardening)

### Fixed (`CI-01`..`CI-07`)
- **`CI-01` (`formal/verify_invariants_symbolic.py`):** Replaced hardcoded sandbox JSON path with portable `Path(__file__).resolve().parent.parent / "data"` (verified on live Ubuntu 24.04 CI with real `Z3` `12/12 unsat` + SymPy `12/12`).
- **`CI-02` (`BUILD.bazel`):** Separated `CORE_COPTS` (hardened, default visibility) from `STRICT_COPTS` (`-fvisibility=hidden` retained on public `aufheber_visor`) so Bazel 7+ `bazel test //...` passes `2/2`.
- **`CI-03` (`src/aufheber_visor_nano.c`):** Replaced C `_start` with an exact x86-64 SysV ABI assembly trampoline (`xorl %ebp,%ebp; andq $-16,%rsp; call av_nano_main; ud2`), fixing Clang `-Os` SSE `movaps` stack-alignment SIGSEGV (`9,728 B` GCC / `9,616 B` Clang).
- **`CI-04` (`src/aufheber_visor.c`):** Rewrote `av_ct_eq` as a branchless register accumulator with opaque `asm` barrier, added Intel SDM trailing `lfence` in `av_rdtscp_cycles`, and updated both Dudect harnesses to constant-address updates, `mfence; lfence`, and branchless `bins[is_a][i]` storage without weakening `|t| > 4.5` (Clang `|t| = 0.90`; Local Release `0.456`; ASan+UBSan `0.79`).
- **`CI-05` (`src/aufheber_visor.c`):** Added `av_invoke_stella_codelet` with Clang-only `__attribute__((no_sanitize("function")))` strictly for the two page-aligned `mmap` RX sealed-codelet calls so Clang 17+ `-fsanitize=function` does not SEGV at `[fn - 8]`.
- **`CI-06` (`src/aufheber_visor.c`):** Reversed acquire load order (`rights_mask` before `fuse.tripped`) in `av_syscall_dispatch` and `av_syscall_batch` for C11 release-acquire causal ordering against `av_tenant_quarantine` (`RT-48`).
- **`CI-07` (`src/aufheber_visor.c`):** Filled `cqes[0..count-1]` with `AV_ERR_QUARANTINED` and `ret = 0` on pre-entry quarantine return in `av_syscall_batch`, preventing reused CQE rings from exposing stale `AV_OK` entries (`RT-45`).

### Adjudicated
- Verified live on Ubuntu 24.04 AWS `Linux 7.0.0-1018-aws` with active hardware PKU (`TIER3_HW_PKU_WRPKRU_ACTIVE`, `PKU=1`, `OSPKE=1`, `0x3f`, `mseal=1`, `MDWE=1`): `1.67 ns/op` batched `getpid()` (`7,197×` vs. published gVisor), `3.45 MiB` 1T `VmRSS`, `48/48 PASS`, `100k` ASan+UBSan fuzz ops (`0` crashes).

## [4.0.0] - 2026-12-28

### Security & Concurrency Fixes (`SEC-23`..`SEC-36`)
- **`SEC-23` (Critical, Host DoS):** Banned unguarded `IDIV` (`0xF7 /7`) in `stella_v5_verifier.c`, preventing guest codelets from triggering unrecoverable `#DE` (`SIGFPE`) traps via division by zero or `INT64_MIN / -1` (`RT-37`).
- **`SEC-24` (Critical, Memory Safety):** Enforced runtime `SolV5CapEnv` vs. `StellaV5Contract` validation (`n_slices`, non-NULL backing pointers, `len <= cap`, `cap * elem_size >= slice_cap_bytes` without overflow, `n_dicts` capacity) at capability admission and preserved per-build contracts (`AV_ERR_CONTRACT_MISMATCH`, `RT-38`, Formal Theorem `T12`).
- **`SEC-25` (Critical, Use-After-Free):** Fixed concurrent voucher slot allocation TOCTOU and `av_voucher_free` UAF via serialized allocation under `ctrl_lock`, lock-free `active_ops` pin-drain, and an atomic `AV_VMETA_DRAINING` reclamation bit (`RT-46`).
- **`SEC-26` (Critical, Concurrency):** Fixed quarantine, slot-rights, and bridge-release concurrency races by establishing a strict `ctrl_lock -> slot_lock_exclusive` hierarchy, atomic `rights_mask` / `in_use` / `is_stateful` / `generation` fields, and never calling `av_fuse_record_fault` under locks (`RT-48`).
- **`SEC-27` (High, Audit Integrity):** Synchronized SHA-256 audit chain recording/verification, receipt hash indexing, and tenant/pipe/VFS tables under `ctrl_lock`; removed the arbitrary `< 32` swap audit cutoff and added explicit `audit_total_events` and `audit_dropped` overflow tracking (`RT-43`).
- **`SEC-28` (High, Resource Exhaustion):** Fixed 64-to-32-bit `iters` truncation in `AV_SYS_EXEC_CAP_BATCH` and capped cumulative fuel (`fuel * iters <= AV_MAX_FUEL_BUDGET`) to close 4,096× fuel amplification (`RT-39`, Formal Theorem `T11`).
- **`SEC-29` (High, VFS Safety):** Rejected duplicate VFS paths (`AV_ERR_ALREADY_EXISTS`), rejected `initial_data == NULL && len > 0`, validated `dst_vh` prior to past-EOF early returns, and added atomic `size_bytes`/`mtime_ns` + per-file `io_lock` (`RT-40`).
- **`SEC-30` (High, IPC Race):** Added cache-line-separated producer/consumer spinlocks (`prod_lock`, `cons_lock`) on `AvPipeMeta` for race-free same-tenant multi-threaded MPMC pipe I/O (`RT-47`).
- **`SEC-31` (Medium, Signal Safety):** Isolated `av_verify_tier2_mmu_fault` inside a forked child process (`SIG_DFL` `SIGSEGV`) to eliminate process-global signal-handler races (`RT-32`).
- **`SEC-32` (Medium, CPU Portability):** Guarded `av_pku_wrpkru_gate` with a cached `CPUID` `PKU && OSPKE` check (fail-closed on non-PKU CPUs, preventing `SIGILL`) and added `AV_PKRU_RESTORE_SAVED` (`RT-42`).
- **`SEC-33` (Medium, Sealing Hardening):** Enforced `F_SEAL_EXEC` in `alkahest_seal` strict mode, capped code size at 64 KiB before `memfd_create`, and added `EINTR` retry loops around `waitpid` (`RT-44`).
- **`SEC-34` (Low, Robustness):** Added NULL pointer guards and volatile constant-time comparison barriers in `ns_ed25519_verify`, looped `read`/`write` with `EINTR` handling in `aufheber_visor_nano.c`, and fixed the `cropped_per_class` ctypes struct field name in `python/aufheber_visor.py` (`RT-44`).
- **`SEC-35` (High, Batch Quarantine):** Checked cross-thread tenant quarantine on every iteration of `av_syscall_batch`, closing the all-`AV_OK` streak bypass (`RT-45`).
- **`SEC-36` (Critical, Code UAF):** Fixed re-admission of active `build_idx == 1` unmapping live `entry_rx` before quiescence and standby `build_idx == 0` re-admission silently clobbering `active_build_idx` without a bridge (`RT-41`).

### Changed (Breaking Public ABI `0x040000`)
- Standardized public API and documentation terminology (`AvMemoryAudit`, `av_audit_memory_footprint`, `AvFaultFuse`, and `docs/SECURITY_AUDIT.md`) to conventional systems-engineering naming.
- Expanded regression suite to `48/48` adversarial & concurrency vectors (`RT-01`..`RT-48`) and formal proofs to `12/12` QF_BV / SymPy theorems.

## [3.0.0] - 2026-12-28
- Added zero-trap SQE/CQE batch ring (`av_syscall_batch`), fused VFS (`AV_SYS_VFS_PREAD_PATH`), Spectre-v1 `av_nospec_index()` bounds clamping, hardware isolation probing (`CPUID`, TIER2 MMU self-check, `WRPKRU` gate), RDTSCP Dudect constant-time auditor, SHA-256 audit hash chain, O(1) hashed receipt cache, freestanding `aufheber_visor_nano` binary, `36/36` security vectors, `100,000`-op 5-mode ASan+UBSan fuzzer, and `10/10` formal invariants.

## [2.0.0] - 2026-12-27
- Remediated v1 audit findings (`SEC-01`–`SEC-12`), reaching `26/26` security tests, `5/5` Z3 `unsat` proofs, `50,000` ASan+UBSan fuzz ops (`0` crashes), hermetic Make/CMake/Bazel/pkg-config/CI packaging, and bare-metal verification on AMD Ryzen 5 3600X / Linux 7.3.6 (`STRICT_0x2F_MSEAL_MDWE`, `5.0 ns` `getpid`, `1.70 us` warm receipt, `2.95 MiB` `VmRSS`).

## [1.0.0] - 2026-12-27
- Initial AUFHEBER-VISOR prototype integrating Alkahest Seal, Stella v5 SFI verifier, freestanding Ed25519 receipts, guard-paged Memory Vouchers, DAD unimodular live swaps, and Tier-0 fault circuit breaker.
