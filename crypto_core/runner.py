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
    build_sweep_row,
    calc_metrics,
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


def run_matrix(
    client: Stm32Client,
    targets: Sequence[tuple[str, str]],
    direction: str,
    iters: int,
    sizes: Sequence[int],
    sysclk_hz: int = DEFAULT_SYSCLK_HZ,
    warmup: int | None = None,
    on_point: ProgressCallback | None = None,
    on_log: LogCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> list[SweepPoint]:
    """Execute BENCH across every (size, algo, mode) pair and emit progress callbacks."""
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

            metrics = calc_metrics(res, sysclk_hz=sysclk_hz)
            row = build_sweep_row(algo, mode, direction, res, metrics)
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
    sysclk_hz: int = DEFAULT_SYSCLK_HZ,
    warmup: int | None = None,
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
        on_point=on_point,
        on_log=on_log,
        cancel_event=cancel_event,
    )


def run_compare_sweep(
    client: Stm32Client,
    direction: str,
    iters: int,
    sizes: Sequence[int],
    sysclk_hz: int = DEFAULT_SYSCLK_HZ,
    warmup: int | None = None,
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
        on_point=on_point,
        on_log=on_log,
        cancel_event=cancel_event,
    )
