"""aufheber_visor.py — Thin zero-dependency ctypes integration wrapper for libaufheber_visor.so (v4.1.0).

Memory Footprint Note: Importing CPython adds ~10–20 MiB VmRSS overhead compared to linking
libaufheber_visor.a directly in native C11/C++/Rust (~2.7–3.5 MiB VmRSS) or running the
standalone zero-libc aufheber_visor_nano primitive floor probe (~1.9 MiB VmRSS, <10 KiB ELF).
This wrapper is provided strictly for control-plane orchestration and cross-language integration.
"""
from __future__ import annotations
import ctypes
from pathlib import Path

_LIB_PATH = Path(__file__).resolve().parent.parent / "libaufheber_visor.so"


class AvMemoryAudit(ctypes.Structure):
    _fields_ = [
        ("vm_rss_kib", ctypes.c_uint64),
        ("vm_hwm_kib", ctypes.c_uint64),
        ("vm_size_kib", ctypes.c_uint64),
        ("vm_data_kib", ctypes.c_uint64),
        ("vm_stk_kib", ctypes.c_uint64),
        ("threads", ctypes.c_uint32),
        ("ok", ctypes.c_bool),
    ]


class AvDudectResult(ctypes.Structure):
    _fields_ = [
        ("samples_per_class", ctypes.c_uint32),
        ("cropped_per_class", ctypes.c_uint32),
        ("mean_class_a_cycles", ctypes.c_double),
        ("mean_class_b_cycles", ctypes.c_double),
        ("sd_class_a_cycles", ctypes.c_double),
        ("sd_class_b_cycles", ctypes.c_double),
        ("welch_t", ctypes.c_double),
        ("abs_welch_t", ctypes.c_double),
        ("cohens_d", ctypes.c_double),
        ("leak_detected", ctypes.c_bool),
    ]


def load_library(path: Path | str = _LIB_PATH) -> ctypes.CDLL:
    lib = ctypes.CDLL(str(path))
    lib.av_visor_abi_version.restype = ctypes.c_uint32
    lib.av_visor_abi_version.argtypes = []
    lib.av_audit_memory_footprint.restype = AvMemoryAudit
    lib.av_audit_memory_footprint.argtypes = []
    lib.av_now_ns.restype = ctypes.c_uint64
    lib.av_now_ns.argtypes = []
    lib.av_dudect_audit_ct.restype = AvDudectResult
    lib.av_dudect_audit_ct.argtypes = [ctypes.c_uint32]
    lib.av_dudect_audit_leaky_control.restype = AvDudectResult
    lib.av_dudect_audit_leaky_control.argtypes = [ctypes.c_uint32]
    lib.av_dudect_audit_ed25519_sign.restype = AvDudectResult
    lib.av_dudect_audit_ed25519_sign.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    return lib


def audit_python_process_memory() -> dict[str, int | float | bool | str]:
    """Measure live OS VmRSS and Dudect constant-time audit via libaufheber_visor.so v4.1.0."""
    lib = load_library()
    abi = int(lib.av_visor_abi_version())
    res = lib.av_audit_memory_footprint()
    ct_res = lib.av_dudect_audit_ct(1000)
    leaky_res = lib.av_dudect_audit_leaky_control(1000)
    return {
        "abi_version": f"{(abi >> 16) & 0xFF}.{(abi >> 8) & 0xFF}.{abi & 0xFF}",
        "vm_rss_kib": int(res.vm_rss_kib),
        "vm_rss_mib": round(res.vm_rss_kib / 1024.0, 2),
        "vm_hwm_kib": int(res.vm_hwm_kib),
        "vm_size_kib": int(res.vm_size_kib),
        "threads": int(res.threads),
        "dudect_av_ct_eq_abs_t": round(float(ct_res.abs_welch_t), 3),
        "dudect_av_ct_eq_leak": bool(ct_res.leak_detected),
        "dudect_leaky_ctrl_abs_t": round(float(leaky_res.abs_welch_t), 3),
        "dudect_leaky_ctrl_leak": bool(leaky_res.leak_detected),
        "ok": bool(res.ok),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(audit_python_process_memory(), indent=2))
