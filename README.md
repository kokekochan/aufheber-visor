# AUFHEBER-VISOR v4.0.0

> **Zero-Trap, Formally Verified Capability Hypervisor in ISO C11**
> Integrating **Alkahest Seal** (`memfd` `0x3F` + `mseal` + `MDWE`), **Stella v5** fail-closed x86_64 SFI verifier, multi-tier hardware isolation (`TIER2 mprotect` + audited `WRPKRU`/`LFENCE`), **freestanding Ed25519** signed receipts, **guard-paged atomic Memory Vouchers**, **DAD unimodular clickless live swaps**, a **Tier-0 fault circuit breaker + SHA-256 audit hash chain**, and an **`RDTSCP` Dudect constant-time timing auditor**.

---

## Verified Telemetry & Audit Summary

All measurements are strictly separated into **Bare-Metal Adjudicated** (`BARE_METAL_ADJUDICATED`) and **Cloud Sandbox** (`DEV_GVISOR_NON_ADJUDICATING`) environments.

### 1. Bare-Metal Adjudicated Telemetry (`BARE_METAL_ADJUDICATED`, v2.0.0 Baseline)
Measured on **AMD Ryzen 5 3600X (6C/12T Zen 2), Linux 7.3.6-17-omarchy x86_64, GCC 16.2.1** (archived under `data/baremetal_v2/`):

| Metric | Bare-Metal AUFHEBER v2 | Bare-Metal Linux 7.3.6 | Published gVisor (Lit.) | Speedup vs gVisor / Linux |
|---|---:|---:|---:|---:|
| `getpid()` latency (p50) | **5.0 ns** | 118.0 ns | 12,019 ns | **2,403.8× vs gVisor** (23.6× vs Linux) |
| 64 B pipe round-trip (p50) | **32.0 ns** | 558.0 ns | 22,899 ns | **715.6× vs gVisor** (17.4× vs Linux) |
| VFS `open+read` 64 B (p50) | **40.0 ns** | 2,139.0 ns | — | **53.5× vs Linux** |
| Cold admission / startup (p50) | **206.0 µs** | 368.3 µs (`fork+exit`) | 100–500 ms | **485.5×–2,427.4× vs gVisor** |
| Warm Ed25519 receipt spawn (p50) | **1.70 µs** | 368.3 µs (`fork+exit`) | 100–500 ms | **58,824×–294,118× vs gVisor** (216.6× vs `fork`) |
| DAD live code swap (`n=10,000`) | **30.0 ns** (0 drift) | — | — | 100/100 glitch control caught |
| 4-Thread contention stress | **150k ops / 55.6k swaps** | — | — | **0 corruptions** (25.12 ms) |
| Kernel sealing posture | **`STRICT_0x2F_MSEAL_MDWE`** | `0x3f`, `mseal=0`, `mdwe=0` | — | Z3 **5/5 `unsat`**, Fuzz **50k (0 crashes)** |
| Memory footprint (`VmRSS`, 1T / 4T) | **2.95 MiB / 3.50 MiB** | Python `ctypes`: 13.05 MiB | 24.7 MiB (idle Go) | **8.36× leaner than gVisor** |

### 2. v4.0.0 Hardened Release Verification (`DEV_GVISOR_NON_ADJUDICATING` Cloud Sandbox)
Measured in Linux 4.19.0-gVisor x86_64 sandbox (ready for bare-metal adjudication via `aufheber_visor_baremetal_kit.tar.gz`):

- **14 Red-Team Security & Concurrency Bugs Fixed (`SEC-23`..`SEC-36`):** Root-cause remediation of `IDIV` `#DE` guest DoS, `SolV5CapEnv`/contract bounds mismatch, concurrent voucher allocation/free UAF (lock-free `active_ops` pin-drain), lock-hierarchy and quarantine deadlocks/races, synchronized SHA-256 audit hash chain with overflow accounting, `AV_SYS_EXEC_CAP_BATCH` 64-to-32-bit truncation & fuel-amplification cap, VFS duplicate/NULL/EOF hardening, MPMC pipe spinlocks, forked `TIER2` MMU fault verification, `CPUID` `PKU && OSPKE` gate guard, `Alkahest` 64 KiB cap & strict `F_SEAL_EXEC`, Ed25519/nano/Python robustness fixes, cross-thread mid-batch quarantine checks, and active/standby build slot UAF prevention. See [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) for the complete finding-by-finding audit ledger.
- **Adversarial & Concurrency Regression Suite:** **`48/48` PASS** (`RT-01`..`RT-48`) under both `-O3` release and `-fsanitize=address,undefined` builds.
- **Formal & Fuzz Verification:** **`12/12` Formal Invariants PROVEN** (`formal/aufheber_visor_invariants.smt2` + `formal/verify_invariants_symbolic.py`) and **`100,000` 5-mode ASan+UBSan fuzz iterations (`0` crashes, `0` sanitizer traps, `6,194.71 ms`, `16,142.8 ops/s`)**.
- **Batched SQE/CQE Capability Ring & Fused VFS (p50, sandbox):**
  - `getpid`: `17.76 ns` -> `6.94 ns/op` (batch64, **-60.9%**, `148.6×` vs OS `1,030.84 ns`)
  - `exec_cap`: `68.57 ns` -> `7.02 ns/op` (batch64, **-89.8%**)
  - `pipe 64B`: `98.68 ns` -> `77.22 ns/op` (batch32, **-21.7%**, `32.7×` vs OS `2,526.18 ns`)
  - `VFS open+read64`: `102.10 ns` -> `81.95 ns` (fused) -> `73.84 ns/op` (batch32, **-27.7%**, `79.1×` vs OS `5,841.50 ns`)
  - `warm_receipt`: `3.613 µs` (`326.2×` vs OS `fork+exit` `1,178.68 µs`)
- **Freestanding Zero-Libc Nano Binary (`aufheber_visor_nano`):** **`9,600 B` (`9.38 KiB`)** static ELF, **`2.10 ns/op`** (`2,097 ps/op`) Spectre-masked capability dispatch, `voucher_guard_ok=true`, `0x2F` memfd seals, **`944 KiB` (`0.92 MiB`) `VmRSS`** (`VmData=0 KiB`).
- **Constant-Time `RDTSCP` Dudect Audit (`|t| > 4.5` threshold):**
  - Positive leaky `memcmp` calibration control: **`|t| = 1492.36`** (`d = 36.20`, **LEAK CAUGHT**).
  - Target `av_ct_eq` (256 B): **`|t| = 0.18`** (`d = 0.00`, **PASS**).
  - Target `av_receipt_verify` (valid-encoding Ed25519 scalar `S`): **`|t| = 0.20`** (`d = 0.02`, **PASS**).
- **Binary Hardening & ABI Hygiene:** **`30` `AV_API`-only** exported `av_*` symbols in `libaufheber_visor.so` (`205,664 B`), Full RELRO (`BIND_NOW`), non-executable stack (`GNU_STACK RW`), verified `rdpkru`/`wrpkru`/`lfence`/`sbb` instructions, and `4.71 MiB` (`4,824 KiB`) 1T C11 `VmRSS` vs `22.16 MiB` (`22,696 KiB`) Python `ctypes`.

---

## Repository Layout

```
aufheber_visor/
├── include/aufheber_visor.h           # Public ISO C11 ABI v4.0.0 (0x040000)
├── src/
│   ├── aufheber_visor.c               # Core hypervisor, capability rings, DAD, Dudect, audit chain
│   ├── aufheber_visor_bench.c         # 48-vector security/concurrency suite + benchmark harness
│   └── aufheber_visor_nano.c          # Freestanding -nostdlib minimal binary (9.6 KB static ELF)
├── third_party/aufheber_core/         # Vendored Stella v5 verifier, Alkahest Seal, Ed25519/SHA-256
├── tests/fuzz_visor.c                 # 5-mode libFuzzer / standalone ASan+UBSan fuzzer
├── formal/                            # 12 QF_BV SMT-LIB2 invariants + SymPy verifier
├── python/aufheber_visor.py           # Zero-dependency ctypes bindings + memory/timing audit
├── docs/SECURITY_AUDIT.md             # Complete SEC-01..SEC-36 red-team audit & remediation ledger
├── scripts/
│   ├── run_baremetal_verify.sh        # One-command bare-metal verification & results packager
│   └── analyze_and_plot_v4.py         # Reproducible telemetry aggregation & figure generation
├── .github/workflows/ci.yml           # GitHub Actions CI (Make, CMake, ASan+UBSan, Z3, Python)
├── Makefile, CMakeLists.txt, BUILD.bazel, MODULE.bazel, aufheber-visor.pc
└── LICENSE, SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, CHANGELOG.md
```

---

## Hermetic Build & Integration

### GNU Make (Release + Hardening + ASan/UBSan 100k Fuzz + Nano)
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
- **Hardware PKU (`WRPKRU`):** Verified in disassembly and dynamically guarded by cached `CPUID` `PKU && OSPKE` checks (fail-closed on non-PKU CPUs), but physically absent on AMD Zen 2 (`Ryzen 5 3600X`); requires Intel Ice Lake+ or AMD Zen 3+ bare metal for live TIER3 activation.
- **License:** Apache-2.0 (`LICENSE`).
