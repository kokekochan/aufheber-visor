# Security policy

The project supports **4.0.x**. Versions 2.0.x and 3.0.x are deprecated, and 1.0.x is unsupported. See the [internal audit log](docs/SECURITY_AUDIT.md) for individual findings and fixes.

## Trust boundary

The host application, runtime, verifier, and Linux kernel are trusted. Guest code runs in the host process. The runtime accepts restricted x86-64 codelets up to 64 KiB. It provides no general Linux process boundary for arbitrary executables.

- **Admission** seals code before verification and checks the supplied memory against the codelet contract.
- **Memory access** uses tenant-owned handles with generation and bounds checks. Active operations pin the backing memory during use.
- **Execution** limits the cumulative fuel budget for a batch to 10,000,000 and checks tenant quarantine during dispatch.

The [regression suite](src/aufheber_visor_bench.c) exercises specific cases. The [formal checks](formal/) cover selected modeled properties. Neither establishes complete isolation of the compiled runtime.

## Deployment requirements

For production, use bare-metal Linux 6.10 or later with `strict_baremetal = true`. Inspect the actual kernel and CPU capabilities before deployment.

The [recorded gVisor run](data/aufheber_visor_v4_bench.json) lacked `mseal`, `PR_SET_MDWE`, and hardware protection keys. Treat it as a development run. The protection-key gate requires both PKU and OSPKE and declines to call the supplied function when support is absent.

Bounds masking cannot eliminate all transient execution side channels. If tenants require separate physical cores, disable simultaneous multithreading or use tenant-aware core scheduling.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities. Report privately via GitHub Security Advisories with:
- Affected version and commit SHA
- Minimal C11 reproducer (preferably triggering under `make sanitize`)
- Observed vs. expected `AvStatus` / sanitizer trace
