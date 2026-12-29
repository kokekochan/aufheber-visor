# AUFHEBER-VISOR v4.1.0

> **Zero-Trap, Formally Verified Capability Hypervisor in ISO C11**
> Integrating **Alkahest Seal** (`memfd` `0x3F` with `0x2F` fallback, Linux `>= 6.10` `mseal` with explicit VMA-retention accounting, and `PR_SET_MDWE` strict-mode enforcement), **Stella v5** fail-closed x86_64 SFI verifier with host ASLR pointer non-disclosure (`V5_ERR_PTR_LEAK`) and dictionary `slot_mask`/`slot_cap` validation, **per-tenant hardware PKU (`pkey_alloc`/`pkey_mprotect`/`WRPKRU`+`LFENCE`)** plus forked `SEGV_PKUERR`/`mprotect` probes, **freestanding RFC 8032 Ed25519** (with small-order torsion rejection and secret-key Dudect timing verification), **pinned guard-paged Memory Vouchers**, **DAD unimodular live swaps with bridge contract checking and atomic rollback**, a **saturating Tier-0 fault circuit breaker + SHA-256 audit hash chain**, and an **`RDTSCP` Dudect constant-time timing auditor**.

---

## Verified Telemetry & Audit Summary

All measurements are strictly separated into **Bare-Metal / Cloud-VM Adjudicated** (`BARE_METAL_ADJUDICATED`) and **Local Cloud Sandbox** (`DEV_GVISOR_NON_ADJUDICATING`) environments.

### 1. Adjudicated Telemetry (`BARE_METAL_ADJUDICATED` — Historical AWS Linux 7.0 CI & Bare-Metal Ryzen 5 3600X)
Measured on **v4.0.0 Ubuntu 24.04 AWS `Linux 7.0.0-1018-aws` CI (Hardware PKU `PKU=1`, `OSPKE=1`, Run `52377124325`)** and **v2.0.0 AMD Ryzen 5 3600X (6C/12T Zen 2, `Linux 7.3.6-17-omarchy`, `data/baremetal_v2/`)**:

| Metric | v4.0.0 AWS Linux 7.0 (PKU=1) | v2.0.0 Bare-Metal Ryzen 3600X | Published gVisor (Lit.) | Speedup vs gVisor / Linux |
|---|---:|---:|---:|---:|
| `getpid()` single (p50) | 7.31 ns | **5.0 ns** | 12,019 ns | **1,644×** (AWS) / **2,404×** (BM) |
| `getpid()` batch64 (p50) | **1.67 ns/op** | — (v4 kit) | 12,019 ns | **7,197× vs gVisor** (60.9× vs Linux 7.0) |
| `exec_cap` batch64 (p50) | **2.59 ns/op** | 15.0 ns (1×) | — | **8.4×** faster than v4 single (21.73 ns) |
| 64 B pipe round-trip (p50) | 41.72 ns (b32) | **32.0 ns** | 22,899 ns | **549×** (AWS) / **716×** (BM) |
| VFS `open+read` 64 B (p50) | **39.59 ns** (b32) | 40.0 ns | — | **23.3×** vs AWS Linux / **53.5×** BM |
| Cold admission / startup (p50) | **206.7 µs** | **206.0 µs** | 100–500 ms | **484×–2,427× vs gVisor** |
| Cached O(1) re-admission (p50) | **1.804 µs** | **1.700 µs** | 100–500 ms | **165.2×** (AWS) / **216.6×** (BM) vs `fork` |
| Kernel sealing & HW isolation | `PKU=1`, `OSPKE=1`, `0x3f`, `mseal=1`, `MDWE=1` | `STRICT_0x2F_MSEAL_MDWE` (`0x3f`, `mseal=1`, `MDWE=1`, Zen 2 no PKU) | — | Full Linux `>= 6.10` sealing verified |
| Memory footprint (`VmRSS`, 1T) | **3.45 MiB** | **2.95 MiB** (Py: 13.05 MiB) | 24.70 MiB (idle Go) | **7.16×** (AWS) / **8.36×** (BM) leaner |

> **Scope Note on Cached Re-Admission vs. Cold Spawn:** The `1.70–1.80 µs` (`4.45 µs` sandbox) fast path (`AV_OK_WARM_RECEIPT`) performs an O(1) SHA-256 code+contract lookup against an already-sealed build in the tenant-scoped receipt cache; fresh uncached admission (`av_cold_admit`) takes `206.0–206.7 µs` on bare metal/AWS.

### 2. Local Sandbox v4.1.0 Waterproofing Release Verification (`DEV_GVISOR_NON_ADJUDICATING`)
Measured on `Linux 4.19.0-gvisor` x86_64 across **10/10 consecutive Release + 3/3 consecutive ASan/UBSan** verification runs:

- **54 Total Audit Remediations (`SEC-01`..`SEC-47` + `CI-01`..`CI-07`):** Round 5 (`v4.0.0 -> v4.1.0`) closed 11 additional security, isolation, cryptographic, and formal-proof gaps (`SEC-37`..`SEC-47`): dictionary `slot_mask`/`slot_cap` wrap safety, per-tenant Linux PKU `pkey_alloc`/`pkey_mprotect` + `SEGV_PKUERR` probe, DAD bridge contract validation + atomic writable-slice rollback, voucher rights ceiling (`0` & escalation rejection), removal of unpinned `av_voucher_get_ptr()` in favor of `av_voucher_pin`/`av_voucher_unpin_handle`, Stella v5 Pass-5 host ASLR pointer non-disclosure (`V5_ERR_PTR_LEAK`), explicit `mdwe_enforced_in_process` telemetry, `mseal` VMA retention tracking (`mseal_vmas_retained`) + `0x3F -> 0x2F` fallback, kernel-voucher leak fix, Ed25519 small-order torsion rejection + secret-key `ns_ed25519_sign` Dudect audit, and saturating `UINT32_MAX` Tier-0 fault counters. See [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md).
- **Adversarial & Concurrency Regression Suite:** **`56/56` PASS** (`RT-01`..`RT-56`) across 10/10 Release `-O3` runs and 3/3 `-fsanitize=address,undefined` runs.
- **Formal & Fuzz Verification:** **`13/13` Non-Tautological Formal Invariants PROVEN** (`formal/aufheber_visor_invariants.smt2` + `formal/verify_invariants_symbolic.py`, including upgraded `T5` saturating transition, 4-step unrolled `T10` batch state machine, quantified `T12` slice indexing, and `T13` dictionary `slot_mask`/`slot_cap` safety) and **`200,000` combined 5-mode fuzz iterations (`100k` ASan+UBSan in `6,151.13 ms` + `100k` Release in `223.14 ms`, `0` crashes)**.
- **Batched SQE/CQE Capability Ring & Fused VFS (p50, v4.1.0 sandbox):**
  - `getpid`: `16.25 ns` -> `3.89 ns/op` (batch64, **192.6×** vs OS `749.15 ns`)
  - `exec_cap`: `49.28 ns` -> `4.86 ns/op` (batch64, **10.1×** amortization)
  - `pipe 64B`: `111.42 ns` -> `83.59 ns/op` (batch32, **33.4×** vs OS `2,788.02 ns`)
  - `VFS open+read64`: `124.35 ns` -> `95.55 ns` (fused) -> `86.00 ns/op` (batch32, **90.9×** vs OS `7,819.20 ns`)
  - `cached_readmit`: `4.450 µs` (**269.8×** vs OS `fork+exit` `1,200.6 µs`)
- **Standalone Freestanding Nano Floor Probe (`aufheber_visor_nano`):** **`9,640 B` (`9.41 KiB`)** static `-nostdlib` ELF measuring the raw Spectre-masked dispatch and guard-page primitive floor (`2,102 ps/op`, `voucher_guard_ok=true`, `1,708 KiB` / `1.67 MiB` `VmRSS`, `VmData = 0 KiB`). This standalone binary is a primitive floor probe, not a drop-in feature-equivalent hypervisor.
- **Constant-Time `RDTSCP` Dudect Audit (strict `|t| > 4.5` threshold, 5% low / 10% high crop):**
  - Positive leaky `memcmp` calibration control: **`|t| = 239.99`** (min `213.25` across 10 runs, **LEAK CAUGHT**).
  - Target `av_ct_eq` (256 B): **`|t| = 0.07`** Release (max `0.94` across 10 runs) / **`0.27`** ASan+UBSan / **`1.31`** Python `ctypes` (**PASS**).
  - Target `av_receipt_verify` (Ed25519): **`|t| = 0.24`** Release (max `1.03` across 10 runs) / **`0.05`** ASan+UBSan (**PASS**).
  - Target `ns_ed25519_sign` (secret-key scalar multiplication): **`|t| = 1.53`** Release (max `2.93` across 10 runs) / **`0.15`** ASan+UBSan (**PASS**).
- **Binary Hardening & ABI Hygiene:** Strictly **`33` `AV_API`-only** exported `av_*` symbols in `libaufheber_visor.so` (`230,792 B`), Full RELRO (`BIND_NOW`), non-executable stack (`GNU_STACK RW`), verified `rdpkru`/`wrpkru`/`lfence`/`sbb` instructions, `3.79 MiB` (`3,884 KiB`) 1T C11 `VmRSS` vs `22.57 MiB` (`23,108 KiB`) Python `ctypes`, and exact end-of-run audit conservation (`256 retained + 33,613 dropped == 33,869 total`).

---

## Repository Layout

```
aufheber_visor/
├── include/aufheber_visor.h           # Public ISO C11 ABI v4.1.0 (0x040100)
├── src/
│   ├── aufheber_visor.c               # Core hypervisor, per-tenant PKU, pinned vouchers, DAD rollback, Dudect
│   ├── aufheber_visor_bench.c         # 56-vector security/concurrency suite + benchmark harness
│   └── aufheber_visor_nano.c          # Standalone -nostdlib primitive floor probe (9.6 KB static ELF)
├── third_party/aufheber_core/         # Vendored Stella v5 verifier (ASLR non-disclosure), Alkahest Seal, Ed25519/SHA-256
├── tests/fuzz_visor.c                 # 5-mode libFuzzer / standalone ASan+UBSan fuzzer
├── formal/                            # 13 non-tautological QF_BV SMT-LIB2 invariants + SymPy verifier
├── python/aufheber_visor.py           # Zero-dependency ctypes bindings + memory/timing audit
├── docs/SECURITY_AUDIT.md             # Complete SEC-01..SEC-47 + CI-01..CI-07 audit ledger
├── scripts/
│   ├── run_baremetal_verify.sh        # One-command bare-metal verification & results packager
│   └── analyze_and_plot_v4.py         # Reproducible telemetry aggregation & figure generation
├── .github/workflows/ci.yml           # GitHub Actions CI (Make, CMake, Bazel, ASan+UBSan, Z3 13/13, Python)
├── Makefile, CMakeLists.txt, BUILD.bazel, MODULE.bazel, aufheber-visor.pc
└── LICENSE, SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, CHANGELOG.md
```

---

## Hermetic Build & Integration

### GNU Make (Release + Hardening + ASan/UBSan 100k Fuzz + Nano Probe)
```sh
make all test check-hardening sanitize
python3 formal/verify_invariants_symbolic.py
python3 python/aufheber_visor.py
```

### CMake + CTest
```sh
cmake -S . -B build-cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-cmake -j
ctest --test-dir build-cmake --output-on-failure
```

### Bazel 7+ (Bzlmod Hermetic)
```sh
bazel test --test_output=errors //...
```

### Bare-Metal One-Command Adjudication
```sh
tar -xzf aufheber_visor_baremetal_kit.tar.gz
./aufheber_visor_kit/run_baremetal_verify.sh
```
Emits one self-contained, SHA-256-verified results archive (`aufheber_visor_v4_baremetal_results_<host>_<ts>.tar.gz`).

---

## Architectural Scope & Engineering Caveats
- **Not a drop-in arbitrary Linux ELF sandbox:** AUFHEBER-VISOR executes Stella v5-verified capability codelets against handle-authenticated vouchers and dissolved syscalls; running arbitrary unmodified POSIX binaries still requires a full syscall-emulation or VM boundary (e.g., gVisor, Firecracker).
- **Amdahl's Law:** Reaching `>=200×` end-to-end speedup over gVisor requires `>=99.58%` of wall time in syscall/IPC/cold-start overhead; compute-bound workloads (`50%` syscall time) cap at `<=2.0×`.
- **Hardware PKU (`WRPKRU` + `pkey_mprotect`):** Per-tenant `pkey_alloc`/`pkey_mprotect` and `av_verify_tier3_pku_fault` (`SEGV_PKUERR`) require Intel Ice Lake+ or AMD Zen 3+ bare-metal CPUs with OS-enabled PKU (`PKU=1 && OSPKE=1`); non-PKU CPUs (e.g., Zen 2, gVisor) fail closed cleanly (`pku_key = -1`, `tier3_pku_segv_verified = false`). Live hardware-PKU adjudication of v4.1.0's `SEGV_PKUERR` path awaits a PKU-capable bare-metal/CI run.
- **`mseal` VMA Retention:** Because Linux `mseal(2)` permanently locks VMAs against `munmap`, `av_release_sealed_code()` retains sealed mappings for the process lifetime and reports their count in `mseal_vmas_retained`.
- **License:** Apache-2.0 (`LICENSE`).
