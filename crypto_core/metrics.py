"""Benchmark constants, supported algorithm catalog, and derived performance metrics."""

from dataclasses import dataclass
from typing import Any

DEFAULT_SYSCLK_HZ = 96_000_000
GUIDELINE_SIZES = [16, 64, 256, 1024, 4096]
EXTENDED_SIZES = [16, 64, 256, 1024, 4096, 16384, 65536]
DEFAULT_ITERS = 100
MAX_ITERS = 512

SUPPORTED_ALGOS: dict[str, tuple[str, ...]] = {
    "AES128_GCM": ("SW", "HW"),
    "AES256_GCM": ("SW", "HW"),
    "CHACHA20_POLY1305": ("SW",),
}


@dataclass(frozen=True)
class BenchMetrics:
    """Derived throughput and cycle-efficiency metrics for one benchmark run."""

    cpb: float
    throughput_kbs: float
    speedup_vs_sw: float | None = None


def calc_metrics(
    res: dict[str, Any], sysclk_hz: int = DEFAULT_SYSCLK_HZ
) -> BenchMetrics:
    """Compute cycles/byte and KiB/s from an MCU BENCH JSON response."""
    size = int(res["size"])
    avg_cyc = float(res["avg_cyc"])
    avg_us = float(res["avg_us"])

    if size == 0:
        return BenchMetrics(cpb=0.0, throughput_kbs=0.0)

    # Fall back to DWT cycle duration when fast operations take under 1 us on TIM2.
    sec = (avg_us / 1_000_000.0) if avg_us > 0 else (avg_cyc / float(sysclk_hz))
    cpb = avg_cyc / size
    kbs = (size / 1024.0) / sec
    return BenchMetrics(cpb=cpb, throughput_kbs=kbs)


def unscale_std_cyc(res: dict[str, Any]) -> float:
    """Convert fixed-point std_cyc_x100 from MCU JSON into floating-point cycles."""
    return res.get("std_cyc_x100", 0) / 100.0


def unscale_std_us(res: dict[str, Any]) -> float:
    """Convert fixed-point std_us_x100 from MCU JSON into floating-point microseconds."""
    return res.get("std_us_x100", 0) / 100.0


def build_sweep_row(
    algo: str,
    mode: str,
    direction: str,
    res: dict[str, Any],
    metrics: BenchMetrics,
) -> dict[str, Any]:
    """Flatten one MCU benchmark JSON response into a CSV-ready dictionary."""
    return {
        "algo": algo,
        "mode": mode,
        "dir": direction,
        **res,
        "std_cyc": round(unscale_std_cyc(res), 2),
        "std_us": round(unscale_std_us(res), 2),
        "cpb": round(metrics.cpb, 3),
        "kbs": round(metrics.throughput_kbs, 2),
    }
