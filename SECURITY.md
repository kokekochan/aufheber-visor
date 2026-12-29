# Security Policy

## Supported Versions

| Version | Status | Hardening Baseline |
| --- | --- | --- |
| `4.1.x` | Supported (Current) | Full waterproofing remediation (`SEC-01`..`SEC-47`, `CI-01`..`CI-07`), `56/56` security/concurrency suite, `13/13` non-tautological QF_BV formal invariants, Stella v5 host ASLR pointer non-disclosure (`V5_ERR_PTR_LEAK`), per-tenant PKU + `SEGV_PKUERR` probe, pinned voucher leases (unpinned raw pointer API removed), DAD bridge contract validation + rollback, Ed25519 torsion rejection + secret-key Dudect audit, saturating Tier-0 fuses |
| `4.0.x` | Deprecated | Superseded by `4.1.x`; lacks `SEC-37`..`SEC-47` fixes (see `docs/SECURITY_AUDIT.md`) |
| `3.0.x` | Deprecated | Vulnerable to `SEC-23`..`SEC-47` |
| `2.0.x` | Deprecated | Superseded by `4.1.x`; lacks batch ring, Spectre `nospec` masking, and `SEC-23`..`SEC-47` |
| `1.0.x` | Unsupported | Vulnerable to `SEC-01`..`SEC-11` |

## Threat Model & Verified Boundaries

1. **In-Scope Guarantees (`v4.1.0`):**
   - Untrusted x86-64 guest codelets verified by reentrant Stella v5 *after* Alkahest `memfd` sealing (`0x3F` seals with `0x2F` fallback when `F_SEAL_FUTURE_WRITE` is unsupported, plus Linux `>= 6.10` `mseal(2)` with `mseal_vmas_retained` accounting and `strict_baremetal` `PR_SET_MDWE`, capped at `64 KiB` pre-allocation).
   - Host ASLR non-disclosure inside Stella v5 Pass-5 (`V5_ERR_PTR_LEAK`): guest code cannot exfiltrate host slice/dictionary/env/stack pointers directly or transitively into `SolV5CapEnv` outputs, stack spills, ALU operations, or return registers.
   - Zero raw host pointer casts across `av_syscall_dispatch`, `av_syscall_batch`, and public voucher APIs (`av_voucher_get_ptr()` removed in `v4.1.0`; callers must acquire and release explicit `AvVoucherPin` leases via `av_voucher_pin`/`av_voucher_unpin_handle` enforced by atomic pin-drain reclamation and tenant rights ceilings).
   - Strict multi-tenant isolation across capability slots (`AV_MAX_CAPS=16`), admitted DAD bridges (`AV_MAX_BRIDGES=16`, with contract validation and atomic writable-slice rollback on bridge trap), vouchers (`AV_MAX_VOUCHERS=64`), pipes, VFS descriptors, O(1) hashed Ed25519 receipt caches, and per-tenant Linux PKU keys when `PKU=1 && OSPKE=1`.
   - Banned unguarded `IDIV` (`0xF7 /7`), capped cumulative batched capability fuel (`fuel * iters <= 10,000,000`), dictionary `slot_mask`/`slot_cap` wrap protection (`T13`), saturating `UINT32_MAX` Tier-0 fault counters (`T5`), and per-step + pre-entry batch quarantine enforcement (`T10`).
   - Fail-closed OS CSPRNG (`getrandom(2)` / `/dev/urandom`), RFC 8032 Ed25519 with small-order torsion rejection (`ge_is_small_order()`), constant-time RDTSCP Dudect audits covering `av_ct_eq`, `av_receipt_verify`, and secret-key `ns_ed25519_sign` (`|t| <= 4.5`), volatile-barrier secret wiping, and tamper-evident SHA-256 audit chaining with exact `retained + dropped == total` accounting.
2. **Explicit Hardware & Architectural Boundaries:**
   - AUFHEBER-VISOR executes Stella v5-verified capability codelets rather than arbitrary unmodified Linux ELF binaries. Workloads requiring full POSIX binary compatibility still require syscall-emulation or VM isolation (e.g., gVisor, Firecracker).
   - Inside nested gVisor (`Linux 4.19.0-gvisor`), `mseal(2)` (`ENOSYS=38`), `PR_SET_MDWE` (`EINVAL=22`), and CPUID PKU/OSPKE are absent (`DEV_GVISOR_NON_ADJUDICATING`). Production deployment requires bare-metal Linux `>= 6.10` with `strict_baremetal = true`.
   - Software fault isolation with Spectre-v1 `av_nospec_index()` bounds clamping does not by itself eliminate cross-hyperthread transient execution side channels (Spectre v2/MDS/Retbleed); deploy with `SMT=off` or per-core tenant scheduling where cross-tenant microarchitectural isolation is required.
   - Hardware PKU (`pkey_alloc`/`pkey_mprotect`/`WRPKRU`) is fail-closed when `CPUID.OSPKE == 0` or `pkey_alloc` is unavailable, and requires Intel Ice Lake+ or AMD Zen 3+ bare metal for live TIER3 activation.
   - `mseal(2)` permanently prevents `munmap` on sealed code VMAs; long-running processes with frequent cold re-admissions should bound code churn or track `mseal_vmas_retained`.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities. Report privately via GitHub Security Advisories with:
- Affected version and commit SHA
- Minimal C11 reproducer (preferably triggering under `make sanitize`)
- Observed vs. expected `AvStatus` / sanitizer trace
