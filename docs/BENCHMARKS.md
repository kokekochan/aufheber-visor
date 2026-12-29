# Reading the benchmark results

The [v4 reference run](../data/aufheber_visor_v4_bench.json) used Linux 4.19.0-gVisor on x86-64. It measures operations inside a sandbox. The benchmark does not switch between stock and modified gVisor.

## Reproduce the comparison

Follow the [build instructions](../README.md#build-and-run), then run this from the repository root with Python 3.

```sh
python3 - <<'PY'
import json

for path in ("data/aufheber_visor_v4_bench.json", "build/bench.json"):
    with open(path) as f:
        run = json.load(f)
    stats = run["benchmarks_ns"]
    single = stats["av_exec_cap"]["p50"]
    batched = stats["av_exec_cap_batch64"]["p50"]
    print(path, run["host_kernel"], f"{single} ns / {batched} ns = {single / batched:.2f}x")
PY
```

The [harness](../src/aufheber_visor_bench.c) takes 2,000 samples for each execution mode. For each sample it times either 100 separate dispatches or one dispatch with 64 executions. It divides elapsed time by the number of executions before calculating percentiles. The reported p50 is the median of those per-sample averages.

The batched value excludes time spent waiting to fill a batch. For an interactive workload, measure the full request, including queueing and result delivery. For comparisons across runs, record the commit, compiler and flags, CPU, kernel, sandbox, and host load. Keep the JSON from each run.

## Guide to the figures

| Figure | What to look for |
| --- | --- |
| [Latency and batching](../assets/fig_v4_1_latency_and_batch_scaling.png) | The right panel shows v4 results. The left panel combines [v2 bare-metal measurements](../data/baremetal_v2/) with published gVisor values. Warm receipt reuse and cold startup perform different work. |
| [Timing tests and coverage](../assets/fig_v4_2_dudect_and_security_audit.png) | Timing statistics and test counts describe the recorded runs. Passing these checks cannot establish the security of the whole runtime. |
| [Memory footprint](../assets/fig_v4_3_memory_footprint_audit.png) | The left panel reports resident memory across several environments. The right panel reports file sizes on disk. |
| [Scaling and contention](../assets/fig_v4_4_amdahl_and_mt_contention.png) | The left panel models possible application speedups using Amdahl’s law. The right panel reports measurements from different builds and hosts. |

The historical comparisons provide context only. A direct gVisor comparison would require the same workload, host, isolation requirements, and start and stop conditions for both systems.
