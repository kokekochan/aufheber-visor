# Security Policy

## Supported Versions

| Version | Status | Hardening Baseline |
| --- | --- | --- |
| `4.0.x` | Supported (Current) | Full deep-audit remediation (`SEC-01`..`SEC-36`), 48-vector security/concurrency suite, `12/12` QF_BV formal invariants, lock-free voucher pin-drain, MPMC pipe serialization, strict contract/env validation, banned `IDIV` (`0xF7 /7`), ASan/UBSan + 100k OSS-Fuzz harness |
| `3.0.x` | Deprecated | Vulnerable to `SEC-23`..`SEC-36` (see `docs/SECURITY_AUDIT.md`) |
| `2.0.x` | Deprecated | Superseded by `4.0.x`; lacks batch ring, Spectre `nospec` masking, and `SEC-23`..`SEC-36` fixes |
| `1.0.x` | Unsupported | Vulnerable to `SEC-01`..`SEC-11` |

## Threat Model & Verified Boundaries

1. **In-Scope Guarantees (`v4.0.0`):**
   - Untrusted x86-64 guest codelets verified by reentrant Stella v5 *after* Alkahest `memfd` sealing (`0x2F`/`0x3F` seals including `F_SEAL_EXEC`, plus `mseal(2)` + `PR_SET_MDWE` on bare-metal Linux `>= 6.10`, capped at `64 KiB` pre-allocation).
   - Zero raw host pointer casts across `av_syscall_dispatch` and `av_syscall_batch`; all I/O buffers and VFS paths traverse tenant-owned, generation-tagged guard-paged Memory Vouchers with atomic pin-drain reclamation.
   - Strict multi-tenant isolation across capability slots, admitted DAD bridges, vouchers, pipes, VFS descriptors, and O(1) hashed Ed25519 receipt caches, backed by a strict lock hierarchy (`ctrl_lock` -> `slot_lock_exclusive`) and runtime `SolV5CapEnv` vs. `StellaV5Contract` validation.
   - Banned unguarded `IDIV` (`0xF7 /7`) to prevent host `#DE`/`SIGFPE` DoS, capped cumulative batched capability fuel (`fuel * iters <= 10,000,000`), and cross-thread quarantine checks inside batched dispatches.
   - Fail-closed OS CSPRNG (`getrandom(2)` / `/dev/urandom`), constant-time digest/key checks audited with RDTSCP Dudect Welch t-tests, volatile-barrier secret wiping, and tamper-evident SHA-256 audit chaining with explicit overflow accounting.
2. **Explicit Hardware & Architectural Boundaries:**
   - AUFHEBER-VISOR executes Stella v5-verified capability codelets rather than arbitrary unmodified Linux ELF binaries. Workloads requiring full POSIX binary compatibility still require syscall-emulation or VM isolation (e.g., gVisor, Firecracker).
   - Inside nested gVisor (`Linux 4.19.0-gvisor`), `mseal(2)` (`ENOSYS=38`), `PR_SET_MDWE` (`EINVAL=22`), and CPUID PKU/OSPKE are absent (`DEV_GVISOR_NON_ADJUDICATING`). Production deployment requires bare-metal Linux `>= 6.10` with `strict_baremetal = true`.
   - Software fault isolation with Spectre-v1 `av_nospec_index()` bounds clamping does not by itself eliminate cross-hyperthread transient execution side channels (Spectre v2/MDS/Retbleed); deploy with `SMT=off` or per-core tenant scheduling where cross-tenant microarchitectural isolation is required.
   - Hardware PKU (`WRPKRU`) is fail-closed when `CPUID.OSPKE == 0` and requires Intel Ice Lake+ or AMD Zen 3+ bare metal for live TIER3 activation.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities. Report privately via GitHub Security Advisories with:
- Affected version and commit SHA
- Minimal C11 reproducer (preferably triggering under `make sanitize`)
- Observed vs. expected `AvStatus` / sanitizer trace
