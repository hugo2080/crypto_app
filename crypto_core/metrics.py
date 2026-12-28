"""Benchmark constants, supported algorithm catalog, and derived performance metrics."""

from dataclasses import dataclass
from typing import Any

DEFAULT_SYSCLK_HZ = 96_000_000
GUIDELINE_SIZES = [16, 64, 256, 1024, 4096]
EXTENDED_SIZES = [16, 64, 256, 1024, 4096, 16384, 65536]
MIN_SIZE = 0
MAX_SIZE = 65536
DEFAULT_ITERS = 100
MAX_ITERS = 512
DEFAULT_WARMUP = 2
DIRECTIONS: tuple[str, ...] = ("ENC", "DEC")
TEST_SCOPES: tuple[str, ...] = ("ALL", "AES", "EDGE", "CHACHA", "CRC")

SUPPORTED_ALGOS: dict[str, tuple[str, ...]] = {
    "AES128_GCM": ("SW", "HW"),
    "AES256_GCM": ("SW", "HW"),
    "CHACHA20_POLY1305": ("SW",),
}


@dataclass(frozen=True)
class McuInfo:
    """Normalized MCU configuration metadata extracted from a PING response."""

    mcu: str = "STM32U385"
    sysclk_hz: int = DEFAULT_SYSCLK_HZ
    tim2_hz: int = 1_000_000
    buf_cap: int = MAX_SIZE
    dwt_ovh: int = 0
    max_iters: int = MAX_ITERS
    ramfunc: int | None = None
    tables_in_ram: int | None = None
    armasm: int | None = None
    proto_crc: int | None = None

    @classmethod
    def from_ping(cls, ping_resp: dict[str, Any]) -> "McuInfo":
        """Create McuInfo from a verified PING JSON dict, using defaults for absent fields."""

        def _opt_int(key: str) -> int | None:
            val = ping_resp.get(key)
            return int(val) if val is not None else None

        return cls(
            mcu=str(ping_resp.get("mcu", "STM32U385")),
            sysclk_hz=int(ping_resp.get("sysclk_hz", DEFAULT_SYSCLK_HZ)),
            tim2_hz=int(ping_resp.get("tim2_hz", 1_000_000)),
            buf_cap=int(ping_resp.get("buf_cap", MAX_SIZE)),
            dwt_ovh=int(ping_resp.get("dwt_ovh", 0)),
            max_iters=int(ping_resp.get("max_iters", MAX_ITERS)),
            ramfunc=_opt_int("ramfunc"),
            tables_in_ram=_opt_int("tables_in_ram"),
            armasm=_opt_int("armasm"),
            proto_crc=_opt_int("proto_crc"),
        )

    def to_csv_meta(self) -> dict[str, Any]:
        """Return MCU configuration fields appended to exported benchmark CSV rows."""
        return {
            "mcu": self.mcu,
            "sysclk_hz": self.sysclk_hz,
            "armasm": self.armasm if self.armasm is not None else "",
            "ramfunc": self.ramfunc if self.ramfunc is not None else "",
            "tables_in_ram": self.tables_in_ram if self.tables_in_ram is not None else "",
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
    mcu_info: McuInfo | None = None,
) -> dict[str, Any]:
    """Flatten one MCU benchmark JSON response into a CSV-ready dictionary."""
    row: dict[str, Any] = {
        "algo": algo,
        "mode": mode,
        "dir": direction,
        **res,
        "std_cyc": round(unscale_std_cyc(res), 2),
        "std_us": round(unscale_std_us(res), 2),
        "cpb": round(metrics.cpb, 3),
        "kbs": round(metrics.throughput_kbs, 2),
    }
    if mcu_info is not None:
        row.update(mcu_info.to_csv_meta())
    return row


def compute_speedup_map(
    points: list[Any] | tuple[Any, ...],
) -> dict[tuple[str, str, int], float]:
    """Return {(algo, direction, size): sw_avg_cyc / hw_avg_cyc} for SW/HW pairs."""
    sw_avg: dict[tuple[str, str, int], float] = {}
    hw_avg: dict[tuple[str, str, int], float] = {}
    for pt in points:
        key = (pt.algo, pt.direction, pt.size)
        avg_cyc = float(pt.response.get("avg_cyc", 0))
        if pt.mode == "SW":
            sw_avg[key] = avg_cyc
        elif pt.mode == "HW":
            hw_avg[key] = avg_cyc

    speedups: dict[tuple[str, str, int], float] = {}
    for key, hw_val in hw_avg.items():
        sw_val = sw_avg.get(key)
        if sw_val is not None and hw_val > 0:
            speedups[key] = sw_val / hw_val
    return speedups
