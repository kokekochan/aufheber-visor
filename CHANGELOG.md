# Changelog

All notable changes to **AUFHEBER-VISOR** follow Semantic Versioning.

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
