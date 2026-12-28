"""UI-agnostic benchmark orchestration for sweeps and multi-algorithm comparisons."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import threading
from typing import Any

from crypto_core.client import CancelledError, LogCallback, Stm32Client
from crypto_core.metrics import (
    DEFAULT_SYSCLK_HZ,
    SUPPORTED_ALGOS,
    BenchMetrics,
    McuInfo,
    build_sweep_row,
    calc_metrics,
    unscale_std_cyc,
    unscale_std_us,
)
from crypto_core.protocol import ProtocolError


@dataclass(frozen=True)
class SweepPoint:
    """Single completed measurement point returned by sweep and comparison runners."""

    algo: str
    mode: str
    direction: str
    size: int
    response: dict[str, Any]
    metrics: BenchMetrics
    row: dict[str, Any]


ProgressCallback = Callable[[int, int, SweepPoint], None]


def sweep_point_from_csv_row(raw: dict[str, str]) -> SweepPoint:
    """Reconstruct a SweepPoint from a CSV dictionary produced by save_csv."""

    def _int(key: str, default: int = 0) -> int:
        val = raw.get(key)
        if val is None or val == "":
            return default
        return int(float(val))

    def _opt_int(key: str) -> int | None:
        val = raw.get(key)
        if val is None or val == "":
            return None
        return int(float(val))

    def _float(key: str, default: float = 0.0) -> float:
        val = raw.get(key)
        if val is None or val == "":
            return default
        return float(val)

    algo = str(raw["algo"]).strip()
    mode = str(raw["mode"]).strip()
    direction = str(raw["dir"]).strip()
    size = _int("size")
    avg_cyc = _int("avg_cyc")
    avg_us = _int("avg_us")

    std_cyc_x100 = (
        _int("std_cyc_x100")
        if raw.get("std_cyc_x100") not in (None, "")
        else round(_float("std_cyc") * 100.0)
    )
    std_us_x100 = (
        _int("std_us_x100")
        if raw.get("std_us_x100") not in (None, "")
        else round(_float("std_us") * 100.0)
    )

    response: dict[str, Any] = {
        "cmd": raw.get("cmd") or "bench",
        "status": raw.get("status") or "ok",
        "algo": algo,
        "mode": mode,
        "dir": direction,
        "size": size,
        "iters": _int("iters", 1),
        "min_cyc": _int("min_cyc", avg_cyc),
        "med_cyc": _int("med_cyc", avg_cyc),
        "avg_cyc": avg_cyc,
        "max_cyc": _int("max_cyc", avg_cyc),
        "std_cyc_x100": std_cyc_x100,
        "ovh_cyc": _int("ovh_cyc", 0),
        "min_us": _int("min_us", avg_us),
        "med_us": _int("med_us", avg_us),
        "avg_us": avg_us,
        "max_us": _int("max_us", avg_us),
        "std_us_x100": std_us_x100,
    }

    sysclk_hz = _int("sysclk_hz", DEFAULT_SYSCLK_HZ)
    if raw.get("cpb") not in (None, "") and raw.get("kbs") not in (None, ""):
        metrics = BenchMetrics(
            cpb=_float("cpb"),
            throughput_kbs=_float("kbs"),
        )
    else:
        metrics = calc_metrics(response, sysclk_hz=sysclk_hz)

    mcu_info: McuInfo | None = None
    if any(raw.get(k) not in (None, "") for k in ("mcu", "sysclk_hz", "armasm", "ramfunc", "tables_in_ram")):
        mcu_info = McuInfo(
            mcu=str(raw.get("mcu") or "STM32U385"),
            sysclk_hz=sysclk_hz,
            ramfunc=_opt_int("ramfunc"),
            tables_in_ram=_opt_int("tables_in_ram"),
            armasm=_opt_int("armasm"),
        )

    row: dict[str, Any] = {
        "algo": algo,
        "mode": mode,
        "dir": direction,
        **response,
        "std_cyc": round(unscale_std_cyc(response), 2),
        "std_us": round(unscale_std_us(response), 2),
        "cpb": round(metrics.cpb, 3),
        "kbs": round(metrics.throughput_kbs, 2),
    }
    if mcu_info is not None:
        row.update(mcu_info.to_csv_meta())

    return SweepPoint(
        algo=algo,
        mode=mode,
        direction=direction,
        size=size,
        response=response,
        metrics=metrics,
        row=row,
    )


def run_matrix(
    client: Stm32Client,
    targets: Sequence[tuple[str, str]],
    direction: str,
    iters: int,
    sizes: Sequence[int],
    sysclk_hz: int | None = None,
    warmup: int | None = None,
    mcu_info: McuInfo | None = None,
    on_point: ProgressCallback | None = None,
    on_log: LogCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> list[SweepPoint]:
    """Execute BENCH across every (size, algo, mode) pair and emit progress callbacks."""
    effective_sysclk = (
        sysclk_hz
        if sysclk_hz is not None
        else (mcu_info.sysclk_hz if mcu_info is not None else DEFAULT_SYSCLK_HZ)
    )
    points: list[SweepPoint] = []
    total = len(sizes) * len(targets)
    step = 0

    for sz in sizes:
        for algo, mode in targets:
            if cancel_event is not None and cancel_event.is_set():
                raise CancelledError("Przerwano serię pomiarową.")

            res = client.run_bench(
                algo=algo,
                mode=mode,
                direction=direction,
                size=sz,
                iters=iters,
                warmup=warmup,
                on_log=on_log,
                cancel_event=cancel_event,
            )
            if res.get("status") != "ok":
                raise ProtocolError(f"Błąd {algo} {mode} dla size={sz}: {res}")

            metrics = calc_metrics(res, sysclk_hz=effective_sysclk)
            row = build_sweep_row(algo, mode, direction, res, metrics, mcu_info=mcu_info)
            point = SweepPoint(
                algo=algo,
                mode=mode,
                direction=direction,
                size=sz,
                response=res,
                metrics=metrics,
                row=row,
            )
            points.append(point)
            step += 1
            if on_point is not None:
                on_point(step, total, point)

    return points


def run_sweep(
    client: Stm32Client,
    algo: str,
    direction: str,
    iters: int,
    sizes: Sequence[int],
    sysclk_hz: int | None = None,
    warmup: int | None = None,
    mcu_info: McuInfo | None = None,
    on_point: ProgressCallback | None = None,
    on_log: LogCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> list[SweepPoint]:
    """Benchmark all supported modes (SW/HW) of one algorithm across payload sizes."""
    modes = SUPPORTED_ALGOS.get(algo, ("SW", "HW"))
    targets = [(algo, mode) for mode in modes]
    return run_matrix(
        client=client,
        targets=targets,
        direction=direction,
        iters=iters,
        sizes=sizes,
        sysclk_hz=sysclk_hz,
        warmup=warmup,
        mcu_info=mcu_info,
        on_point=on_point,
        on_log=on_log,
        cancel_event=cancel_event,
    )


def run_compare_sweep(
    client: Stm32Client,
    direction: str,
    iters: int,
    sizes: Sequence[int],
    sysclk_hz: int | None = None,
    warmup: int | None = None,
    mcu_info: McuInfo | None = None,
    on_point: ProgressCallback | None = None,
    on_log: LogCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> list[SweepPoint]:
    """Benchmark AES128-GCM (SW/HW), AES256-GCM (SW/HW), and ChaCha20-Poly1305 (SW)."""
    targets = [(algo, mode) for algo, modes in SUPPORTED_ALGOS.items() for mode in modes]
    return run_matrix(
        client=client,
        targets=targets,
        direction=direction,
        iters=iters,
        sizes=sizes,
        sysclk_hz=sysclk_hz,
        warmup=warmup,
        mcu_info=mcu_info,
        on_point=on_point,
        on_log=on_log,
        cancel_event=cancel_event,
    )
