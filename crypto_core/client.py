"""Serial port discovery and thread-safe STM32 UART client."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import threading
import time
from typing import Any

import serial
from serial.tools import list_ports

from crypto_core.protocol import pack_command, unpack_response

STLINK_VID = 0x0483

LogCallback = Callable[[str], None]


class CancelledError(RuntimeError):
    """Raised when an ongoing UART command or benchmark sweep is cancelled."""


@dataclass(frozen=True)
class SerialPortInfo:
    """Normalized serial port metadata safe for both CLI menus and GUI selectors."""

    device: str
    description: str
    is_stlink: bool
    vid: int | None = None


def list_serial_ports() -> list[SerialPortInfo]:
    """Return all currently enumerated COM/TTY serial ports."""
    return [
        SerialPortInfo(
            device=p.device,
            description=p.description,
            is_stlink=(p.vid == STLINK_VID),
            vid=p.vid,
        )
        for p in list_ports.comports()
    ]


def find_stlink_port(ports: Sequence[SerialPortInfo] | None = None) -> SerialPortInfo | None:
    """Return the ST-Link VCP port if exactly one is attached, otherwise None."""
    port_list = list(ports) if ports is not None else list_serial_ports()
    st_ports = [p for p in port_list if p.is_stlink]
    return st_ports[0] if len(st_ports) == 1 else None


class Stm32Client:
    """Thread-safe UART client speaking CMD|CRC32 -> @JSON|CRC32 protocol."""

    def __init__(self, port: str, baud: int = 115200, read_timeout_s: float = 0.25) -> None:
        self.port = port
        self.baud = baud
        self.read_timeout_s = read_timeout_s
        self.ser: serial.Serial | None = None
        self._lock = threading.RLock()

    @property
    def is_open(self) -> bool:
        """Return True while the underlying serial port is open."""
        return self.ser is not None and self.ser.is_open

    def open(self) -> None:
        """Open the serial port if not already open (supports non-context GUI lifecycle)."""
        with self._lock:
            if self.is_open:
                return
            self.ser = serial.Serial(self.port, baudrate=self.baud, timeout=self.read_timeout_s)
            time.sleep(0.1)
            self.ser.reset_input_buffer()

    def close(self) -> None:
        """Close the serial port if open."""
        with self._lock:
            if self.ser is not None and self.ser.is_open:
                self.ser.close()
            self.ser = None

    def __enter__(self) -> "Stm32Client":
        self.open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def send_command(
        self,
        cmd: str,
        timeout_s: float = 10.0,
        on_log: LogCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Send one CRC-protected ASCII command and wait for its verified @JSON response."""
        with self._lock:
            if not self.is_open or self.ser is None:
                raise RuntimeError("Port szeregowy nie jest otwarty.")

            frame, expected_cmd = pack_command(cmd)
            self.ser.reset_input_buffer()
            self.ser.write(frame)
            self.ser.flush()

            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                if cancel_event is not None and cancel_event.is_set():
                    raise CancelledError(f"Anulowano komendę '{cmd.strip()}'.")

                raw = self.ser.readline()
                if not raw:
                    continue

                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue

                if line.startswith("@"):
                    msg = unpack_response(line)
                    if msg.get("cmd") == expected_cmd or msg.get("status") == "err":
                        return msg
                    if on_log is not None:
                        on_log(f"[MCU-ASYNC] {line}")
                elif on_log is not None:
                    on_log(f"[MCU] {line}")

            raise TimeoutError(f"Brak odpowiedzi '@JSON' dla '{cmd}' w {timeout_s:.1f}s.")

    def ping(
        self,
        timeout_s: float = 2.0,
        on_log: LogCallback | None = None,
    ) -> dict[str, Any]:
        """Query MCU clock, buffer capacity, DWT overhead, and protocol flags."""
        return self.send_command("PING", timeout_s=timeout_s, on_log=on_log)

    def run_tests(
        self,
        scope: str = "ALL",
        timeout_s: float = 20.0,
        on_log: LogCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Run on-target self-tests for ALL, AES, EDGE, CHACHA, or CRC."""
        return self.send_command(
            f"TEST {scope.strip().upper()}",
            timeout_s=timeout_s,
            on_log=on_log,
            cancel_event=cancel_event,
        )

    def run_bench(
        self,
        algo: str,
        mode: str,
        direction: str,
        size: int,
        iters: int,
        warmup: int | None = None,
        timeout_s: float | None = None,
        on_log: LogCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Execute one remote BENCH measurement and return its parsed JSON stats."""
        # Scale timeout for large 64 KB software passes so high iteration counts do not expire prematurely.
        effective_timeout = timeout_s if timeout_s is not None else max(15.0, iters * 0.6 + 5.0)
        cmd = f"BENCH {algo} {mode} {direction} {size} {iters}"
        if warmup is not None:
            cmd += f" {warmup}"
        return self.send_command(
            cmd,
            timeout_s=effective_timeout,
            on_log=on_log,
            cancel_event=cancel_event,
        )

    def run_demo(
        self,
        encrypted: bool,
        algo: str,
        mode: str,
        fault: str = "NONE",
        key_hex: str | None = None,
        timeout_s: float = 5.0,
        on_log: LogCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Request one Vsense telemetry packet from STM32 (Alice) over UART."""
        msg_type = "ENC" if encrypted else "PLAIN"
        cmd = f"DEMO {msg_type} {algo} {mode} {fault}"
        if key_hex:
            cmd += f" {key_hex}"
        return self.send_command(
            cmd,
            timeout_s=timeout_s,
            on_log=on_log,
            cancel_event=cancel_event,
        )
