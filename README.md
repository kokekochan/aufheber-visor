# AUFHEBER-VISOR

AUFHEBER-VISOR is a C11 library for running small x86-64 routines inside a Linux process. The host decides which operations each tenant can use. The runtime verifies each routine before execution and lets the host run it repeatedly with a single dispatch.

This model suits applications that can express work as short, bounded routines (called *codelets*). Applications that need to run unmodified Linux binaries or provide a full POSIX environment need a different isolation boundary.

## Build and run

On x86-64 Linux, use GNU Make, GCC or Clang, and the system C development headers. The verifier and signing code are included in the repository.

```sh
git clone https://github.com/kokekochan/aufheber-visor.git
cd aufheber-visor
make -j4
./aufheber_visor_bench build/bench.json
./aufheber_visor_nano > build/nano.json
```

The build produces static and shared libraries, a regression and benchmark executable, and a small standalone program without libc. The commands above keep local results separate from the reference data in `data/`.

Check `redteam.passed` against `redteam.total` in `build/bench.json`. The v4 suite has 48 cases. Check `kernel_posture` to see which protections were available on your host. See the [security policy](SECURITY.md) before running untrusted workloads.

## How execution works

1. **Admission.** The host supplies machine code, a contract describing its memory requirements, and the backing buffers. The runtime seals the code, checks the contract against the buffers, and runs the Stella v5 verifier.
2. **Access.** The host grants permissions to a tenant. The tenant refers to buffers through handles called vouchers. The runtime checks ownership, generation, and bounds before accessing memory.
3. **Dispatch.** The host can execute a capability once with `AV_SYS_EXEC_CAP` or repeat it with `AV_SYS_EXEC_CAP_BATCH`. The second form spreads dispatch overhead across multiple executions. A separate API, `av_syscall_batch`, accepts a sequence of operations.

Start with the [public C API](include/aufheber_visor.h) and the [benchmark harness](src/aufheber_visor_bench.c) for examples of admission, dispatch, and teardown. A [Python binding](python/aufheber_visor.py) is also available.

## What batching changes

In the [recorded v4 run](data/aufheber_visor_v4_bench.json) inside gVisor, repeating a codelet 64 times per dispatch reduced median time per execution from **68.57 ns to 7.015 ns**. Both measurements use AUFHEBER-VISOR in the same sandbox. The 9.77× ratio describes this microbenchmark only.

| Operation | Individual dispatch | Batched, per operation | Batch size |
| --- | ---: | ---: | ---: |
| Execute a capability | 68.570 ns | 7.015 ns | 64 |
| Read tenant process ID | 17.760 ns | 6.937 ns | 64 |
| 64-byte pipe round trip | 98.680 ns | 77.218 ns | 32 |

[Benchmark methodology](docs/BENCHMARKS.md) explains how to calculate these numbers and interpret the graphs.

## Project resources

- [Build options and contribution checks](CONTRIBUTING.md)
- [Security boundaries and private reporting](SECURITY.md)
- [Internal audit history](docs/SECURITY_AUDIT.md)
- [Release notes](CHANGELOG.md) and [Apache 2.0 license](LICENSE)
