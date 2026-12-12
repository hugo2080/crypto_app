"""Reusable backend package for communicating with and benchmarking STM32U385 firmware."""

from crypto_core.client import (
    STLINK_VID,
    CancelledError,
    LogCallback,
    SerialPortInfo,
    Stm32Client,
    find_stlink_port,
    list_serial_ports,
)
from crypto_core.metrics import (
    DEFAULT_ITERS,
    DEFAULT_SYSCLK_HZ,
    EXTENDED_SIZES,
    GUIDELINE_SIZES,
    MAX_ITERS,
    SUPPORTED_ALGOS,
    BenchMetrics,
    build_sweep_row,
    calc_metrics,
    unscale_std_cyc,
    unscale_std_us,
)
from crypto_core.protocol import (
    CRC32_HEX_LEN,
    CrcMismatchError,
    ProtocolError,
    calc_crc32,
    pack_command,
    unpack_response,
)
from crypto_core.runner import (
    ProgressCallback,
    SweepPoint,
    run_compare_sweep,
    run_matrix,
    run_sweep,
)
from crypto_core.storage import save_csv

__all__ = [
    "BenchMetrics",
    "CRC32_HEX_LEN",
    "CancelledError",
    "CrcMismatchError",
    "DEFAULT_ITERS",
    "DEFAULT_SYSCLK_HZ",
    "EXTENDED_SIZES",
    "GUIDELINE_SIZES",
    "LogCallback",
    "MAX_ITERS",
    "ProgressCallback",
    "ProtocolError",
    "STLINK_VID",
    "SUPPORTED_ALGOS",
    "SerialPortInfo",
    "Stm32Client",
    "SweepPoint",
    "build_sweep_row",
    "calc_crc32",
    "calc_metrics",
    "find_stlink_port",
    "list_serial_ports",
    "pack_command",
    "run_compare_sweep",
    "run_matrix",
    "run_sweep",
    "save_csv",
    "unpack_response",
    "unscale_std_cyc",
    "unscale_std_us",
]
