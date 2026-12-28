# Contributing to AUFHEBER-VISOR

## Engineering Standards

1. **Zero-Warning ISO C11:** All core library code must compile cleanly under `-std=c11 -O3 -fPIC -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra -Werror -Wformat=2 -Wshadow`.
2. **Hermetic Builds:** Never introduce `../` relative include/link escapes. All vendored dependencies under `third_party/aufheber_core/` must remain self-contained and auditable.
3. **Public ABI Discipline:** Only explicitly annotated `AV_API` symbols may appear in `libaufheber_visor.so` dynamic exports (`make check-hardening` enforces `BIND_NOW`, `GNU_RELRO`, `GNU_STACK RW`, and `av_*`-only symbol visibility).
4. **Security, Concurrency & Fuzz Gate:** Every pull request must pass `make all test` (48-vector adversarial security and concurrency regression suite, Dudect timing audit, DAD swaps, 4-thread contention stress), `make sanitize` (ASan + UBSan across the full test suite and 100,000-iteration 5-mode fuzz campaign), CMake/CTest, Bazel tests, and the 12-theorem formal verification suite (`formal/aufheber_visor_invariants.smt2` + `formal/verify_invariants_symbolic.py`).
5. **Minimal Memory Footprint:** No background runtime daemons, no OpenSSL/Go/Python dependencies in the C11 core library, and explicit stack/memory budgeting on all worker threads.
6. **Lock Hierarchy Discipline:** Control-plane mutations acquire `v->ctrl_lock` strictly before `av_slot_lock_exclusive`. Never invoke `av_fuse_record_fault` (which may trigger tenant quarantine) while holding `ctrl_lock` or any slot lock.

## Licensing

Contributions are accepted under the Apache License, Version 2.0 (`LICENSE`).
