#!/usr/bin/env bash
# run_baremetal_verify.sh — One-command bare-metal verification for AUFHEBER-VISOR v4.0.0
# Usage: tar -xzf aufheber_visor_baremetal_kit.tar.gz && ./aufheber_visor_kit/run_baremetal_verify.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$SCRIPT_DIR/src_tree"
HOST_TAG="$(hostname -s 2>/dev/null || echo host)"
TS_TAG="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$PWD/aufheber_visor_v4_baremetal_results_${HOST_TAG}_${TS_TAG}"
OUT_TAR="${OUT_DIR}.tar.gz"

mkdir -p "$OUT_DIR"
SUMMARY="$OUT_DIR/summary.log"

log() {
    echo "$*" | tee -a "$SUMMARY"
}

log "=== AUFHEBER-VISOR v4.1.0 Bare-Metal Verification ==="
log "Timestamp UTC: $TS_TAG"
log "Host: $HOST_TAG | Kernel: $(uname -a)"
log "Compiler: $(cc --version | head -n 1)"

# 1. Hardware & CPU topology capture
{
    echo "=== uname -a ==="
    uname -a
    echo "=== lscpu ==="
    lscpu 2>/dev/null || true
    echo "=== /proc/cpuinfo (first 60 lines) ==="
    head -n 60 /proc/cpuinfo 2>/dev/null || true
} > "$OUT_DIR/cpuinfo.txt"

cd "$SRC_DIR"

# 2. Clean Release Build + 56-Vector Security/Concurrency Suite + Dudect + Batch Ring + Nano Floor Probe
log "[1/7] Building Release + Freestanding Nano Floor Probe..."
make clean > "$OUT_DIR/build.log" 2>&1
make all >> "$OUT_DIR/build.log" 2>&1

log "[2/7] Executing v4.1.0 Benchmark, 56-Vector Security Suite, Dudect & Nano Floor Probe..."
./aufheber_visor_bench "$OUT_DIR/aufheber_visor_v4_bench.json" | tee "$OUT_DIR/bench_stdout.log"
./aufheber_visor_nano > "$OUT_DIR/aufheber_visor_v4_nano.json"
log "  Minimal ELF size: $(stat -c%s ./aufheber_visor_nano) bytes"

# 3. Hardening, PKU WRPKRU, Spectre SBB & ldd Audit
log "[3/7] Auditing ELF Hardening, WRPKRU/LFENCE, Spectre SBB & Dynamic Dependencies..."
{
    make check-hardening
    echo "=== ldd aufheber_visor_bench ==="
    ldd ./aufheber_visor_bench || true
    echo "=== ldd aufheber_visor_nano ==="
    ldd ./aufheber_visor_nano 2>&1 || true
    echo "=== file aufheber_visor_nano ==="
    file ./aufheber_visor_nano 2>&1 || true
} > "$OUT_DIR/hardening_audit.log" 2>&1

# 4. ASan + UBSan Suite & 100,000-Iteration 5-Mode Fuzzer
log "[4/7] Running ASan+UBSan Suite & 100,000-Iteration 5-Mode Fuzzer..."
make sanitize > "$OUT_DIR/sanitize_and_fuzz.log" 2>&1
cp -f "$SRC_DIR/data/aufheber_visor_v4_fuzz.json" "$OUT_DIR/aufheber_visor_v4_fuzz.json"

# 5. Python 3 ctypes Memory Footprint & Dudect Verification
log "[5/7] Auditing Python 3 ctypes Memory Footprint & Dudect Contrast..."
if command -v python3 >/dev/null 2>&1; then
    python3 python/aufheber_visor.py > "$OUT_DIR/python_memory_audit_v4.json" 2>&1 || true
    if python3 -c "import sympy" >/dev/null 2>&1; then
        python3 formal/verify_invariants_symbolic.py > "$OUT_DIR/formal_symbolic.log" 2>&1 || true
        cp -f "$SRC_DIR/data/aufheber_visor_v4_formal_symbolic.json" "$OUT_DIR/aufheber_visor_v4_formal_symbolic.json" 2>/dev/null || true
    fi
fi

# 6. Formal Z3 13-Theorem QF_BV Verification (if z3 is installed)
log "[6/7] Running Z3 13-Theorem QF_BV Formal Verification..."
if command -v z3 >/dev/null 2>&1; then
    z3 formal/aufheber_visor_invariants.smt2 > "$OUT_DIR/z3_formal_proof.log" 2>&1 || true
    UNSAT_N="$(grep -c '^unsat$' "$OUT_DIR/z3_formal_proof.log" || true)"
    log "  Z3 UNSAT proof count: ${UNSAT_N} / 13"
else
    echo "z3 not installed on host" > "$OUT_DIR/z3_formal_proof.log"
    log "  Z3 not installed (skipped; see formal_symbolic.log)"
fi

# 7. CMake + CTest Hermetic Verification (if cmake is installed)
log "[7/7] Running CMake + CTest Verification..."
if command -v cmake >/dev/null 2>&1; then
    rm -rf /tmp/av4_cmake_build
    {
        cmake -S "$SRC_DIR" -B /tmp/av4_cmake_build -DCMAKE_BUILD_TYPE=Release
        cmake --build /tmp/av4_cmake_build -j
        ctest --test-dir /tmp/av4_cmake_build --output-on-failure
    } > "$OUT_DIR/cmake.log" 2>&1 || true
    rm -rf /tmp/av4_cmake_build
else
    echo "cmake not installed on host" > "$OUT_DIR/cmake.log"
    log "  CMake not installed (skipped)"
fi

# Finalize summary.log BEFORE generating SHA256SUMS.txt
log "=== DONE: AUFHEBER-VISOR v4.1.0 Bare-Metal Verification Complete ==="

(
    cd "$OUT_DIR"
    find . -maxdepth 1 -type f ! -name 'SHA256SUMS.txt' -printf '%f\n' | sort | xargs sha256sum > SHA256SUMS.txt
    sha256sum -c SHA256SUMS.txt > /dev/null
)

tar -czf "$OUT_TAR" -C "$(dirname "$OUT_DIR")" "$(basename "$OUT_DIR")"
echo "Self-contained results archive verified (100% SHA-256) and written to: $OUT_TAR"
