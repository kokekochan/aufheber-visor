# Contributing to AUFHEBER-VISOR

Start with the [local build and regression run](README.md#build-and-run). For security issues, follow the [private reporting process](SECURITY.md#reporting-a-vulnerability).

## Implementation guidelines

- Keep the C11 core warning-free under the [Makefile](Makefile) flags. Keep dependencies inside the source tree and avoid parent-directory include paths.
- Mark public symbols with `AV_API`. Inspect the exported symbols and ELF hardening flags with `make check-hardening`. Check for RELRO, immediate binding, a non-executable stack, and only intended `av_*` exports.
- Budget stack and memory use for every worker. Keep the core independent of background daemons, OpenSSL, Go, and Python.
- Acquire `v->ctrl_lock` before `av_slot_lock_exclusive`. Release both locks before calling `av_fuse_record_fault`, which may quarantine a tenant.

## Pull request checks

Run the [CI checks](.github/workflows/ci.yml) from the repository root. Use a disposable checkout for the full suite because several targets overwrite tracked JSON files in `data/`. Review the diff before committing.

### Make and Python

Test GCC and Clang in separate clean builds. The sanitizer target runs the regression suite and 100,000 fuzz iterations with AddressSanitizer and UndefinedBehaviorSanitizer. The Python binding loads the shared library.

```sh
make all test
make check-hardening
make sanitize
python3 python/aufheber_visor.py
```

### CMake and Bazel

```sh
cmake -S . -B build-cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-cmake -j
ctest --test-dir build-cmake --output-on-failure
bazel test --test_output=errors //...
```

### Model checks

Install Z3 and Python 3 with SymPy. Expect 12 `unsat` results from Z3, one per modeled property.

```sh
z3 formal/aufheber_visor_invariants.smt2
python3 formal/verify_invariants_symbolic.py
```

Contributions are licensed under [Apache 2.0](LICENSE).
