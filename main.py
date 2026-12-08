import argparse
import csv
from dataclasses import dataclass
import json
import sys
import time
import zlib
from typing import Any

import serial
from serial.tools import list_ports

STLINK_VID = 0x0483
CRC32_HEX_LEN = 8
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def pick_serial_port(cli_port: str | None) -> str:
    """Return CLI port if provided, auto-pick single ST-Link VCP, or ask user."""
    if cli_port:
        return cli_port

    ports = list(list_ports.comports())
    if not ports:
        raise RuntimeError("Brak dostępnych portów COM. Podłącz płytkę NUCLEO.")

    st_ports = [p for p in ports if p.vid == STLINK_VID]
    if len(st_ports) == 1:
        print(f"Wykryto ST-Link: {st_ports[0].device} ({st_ports[0].description})")
        return st_ports[0].device

    print("Dostępne porty COM:")
    for idx, p in enumerate(ports, start=1):
        tag = " [ST-Link]" if p.vid == STLINK_VID else ""
        print(f"  {idx}) {p.device} - {p.description}{tag}")

    choice = int(input("Wybierz numer portu: ").strip())
    return ports[choice - 1].device


class Stm32Client:
    """Line-oriented UART client speaking CMD|CRC32 -> @JSON|CRC32 protocol."""

    def __init__(self, port: str, baud: int = 115200) -> None:
        self.port = port
        self.baud = baud
        self.ser: serial.Serial | None = None

    def __enter__(self) -> "Stm32Client":
        self.ser = serial.Serial(self.port, baudrate=self.baud, timeout=0.25)
        time.sleep(0.1)
        self.ser.reset_input_buffer()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.ser is not None and self.ser.is_open:
            self.ser.close()

    def send_command(
        self,
        cmd: str,
        timeout_s: float = 10.0,
        show_logs: bool = True,
    ) -> dict[str, Any]:
        """Send one ASCII command line and wait for its @JSON response frame."""
        if self.ser is None or not self.ser.is_open:
            raise RuntimeError("Port szeregowy nie jest otwarty.")

        frame, expected_cmd = pack_command(cmd)
        self.ser.reset_input_buffer()
        self.ser.write(frame)
        self.ser.flush()

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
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

                if show_logs:
                    print(f"[MCU-ASYNC] {line}")
            elif show_logs:
                print(f"[MCU] {line}")

        raise TimeoutError(f"Brak odpowiedzi '@JSON' dla '{cmd}' w {timeout_s:.1f}s.")


@dataclass
class BenchMetrics:
    cpb: float
    throughput_kbs: float
    speedup_vs_sw: float | None = None


def calc_metrics(res: dict[str, Any], sysclk_hz: int = 96_000_000) -> BenchMetrics:
    """Compute cycles/byte and KiB/s from MCU benchmark response."""
    size = int(res["size"])
    avg_cyc = float(res["avg_cyc"])
    avg_us = float(res["avg_us"])

    if size == 0:
        return BenchMetrics(cpb=0.0, throughput_kbs=0.0)

    # Jeśli operacja trwała < 1 us, wylicz czas z DWT zamiast dzielić przez 0
    sec = (avg_us / 1_000_000.0) if avg_us > 0 else (avg_cyc / float(sysclk_hz))
    cpb = avg_cyc / size
    kbs = (size / 1024.0) / sec
    return BenchMetrics(cpb=cpb, throughput_kbs=kbs)


GUIDELINE_SIZES = [16, 64, 256, 1024, 4096]
EXTENDED_SIZES = [16, 64, 256, 1024, 4096, 16384, 65536]
DEFAULT_ITERS = 100
MAX_ITERS = 512

SUPPORTED_ALGOS: dict[str, tuple[str, ...]] = {
    "AES128_GCM": ("SW", "HW"),
    "AES256_GCM": ("SW", "HW"),
    "CHACHA20_POLY1305": ("SW",),
}


def measure_one(
    client: Stm32Client,
    algo: str,
    mode: str,
    direction: str,
    size: int,
    iters: int,
    sysclk_hz: int = 96_000_000,
) -> tuple[dict[str, Any], BenchMetrics] | None:
    """Run one remote BENCH command and return parsed JSON + derived metrics, or None on error."""
    # Dla 64KB w SW jedna iteracja trwa ~0.25s -> dajemy bezpieczny timeout
    timeout_s = max(15.0, iters * 0.6 + 5.0)
    res = client.send_command(f"BENCH {algo} {mode} {direction} {size} {iters}", timeout_s=timeout_s, show_logs=False)
    if res.get("status") != "ok":
        print(f"Błąd {algo} {mode} dla size={size}: {res}")
        return None
    return res, calc_metrics(res, sysclk_hz=sysclk_hz)


def build_sweep_row(
    algo: str,
    mode: str,
    direction: str,
    res: dict[str, Any],
    metrics: BenchMetrics,
) -> dict[str, Any]:
    """Flatten one MCU benchmark JSON response into a CSV row with unscaled stddev fields."""
    std_cyc = res.get("std_cyc_x100", 0) / 100.0
    std_us = res.get("std_us_x100", 0) / 100.0
    return {
        "algo": algo,
        "mode": mode,
        "dir": direction,
        **res,
        "std_cyc": round(std_cyc, 2),
        "std_us": round(std_us, 2),
        "cpb": round(metrics.cpb, 3),
        "kbs": round(metrics.throughput_kbs, 2),
    }


def save_rows_csv(default_filename: str, rows: list[dict[str, Any]]) -> None:
    """Prompt user and write accumulated benchmark rows to a CSV file."""
    if not rows:
        return
    save = input("\nZapisać wyniki do CSV? [t/N]: ").strip().lower()
    if save == "t":
        with open(default_filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        print(f"Zapisano: {default_filename}")


def run_sweep(
    client: Stm32Client,
    algo: str,
    direction: str,
    iters: int,
    sizes: list[int],
    sysclk_hz: int = 96_000_000,
) -> None:
    """Benchmark available modes (SW/HW) across payload sizes, print table, optionally save CSV."""
    rows: list[dict[str, Any]] = []
    modes = SUPPORTED_ALGOS.get(algo, ("SW", "HW"))
    has_hw = "HW" in modes

    print(f"\n=== SWEEP {algo} ({direction}, iters={iters}) ===")
    if has_hw:
        print(
            f"{'Size [B]':>8} | {'SW avg±std [cyc]':>17} | {'SW med [cyc]':>12} | "
            f"{'HW avg±std [cyc]':>16} | {'HW med [cyc]':>12} | {'SW KB/s':>9} | {'HW KB/s':>9} | {'Speedup':>7}"
        )
        print("-" * 111)
    else:
        print(
            f"{'Size [B]':>8} | {'SW avg±std [cyc]':>17} | {'SW med [cyc]':>12} | "
            f"{'SW cyc/B':>9} | {'SW KB/s':>9}"
        )
        print("-" * 67)

    for sz in sizes:
        sw_pair = measure_one(client, algo, "SW", direction, sz, iters, sysclk_hz=sysclk_hz)
        if sw_pair is None:
            return
        r_sw, m_sw = sw_pair

        sw_std = r_sw.get("std_cyc_x100", 0) / 100.0
        sw_med = r_sw.get("med_cyc", r_sw["avg_cyc"])
        sw_str = f"{r_sw['avg_cyc']}±{sw_std:.2f}"
        rows.append(build_sweep_row(algo, "SW", direction, r_sw, m_sw))

        if has_hw:
            hw_pair = measure_one(client, algo, "HW", direction, sz, iters, sysclk_hz=sysclk_hz)
            if hw_pair is None:
                return
            r_hw, m_hw = hw_pair

            speedup = (r_sw["avg_cyc"] / r_hw["avg_cyc"]) if r_hw["avg_cyc"] > 0 else 0.0
            hw_std = r_hw.get("std_cyc_x100", 0) / 100.0
            hw_med = r_hw.get("med_cyc", r_hw["avg_cyc"])
            hw_str = f"{r_hw['avg_cyc']}±{hw_std:.2f}"

            print(
                f"{sz:>8} | {sw_str:>17} | {sw_med:>12} | "
                f"{hw_str:>16} | {hw_med:>12} | "
                f"{m_sw.throughput_kbs:>9.1f} | {m_hw.throughput_kbs:>9.1f} | {speedup:>6.2f}x"
            )
            rows.append(build_sweep_row(algo, "HW", direction, r_hw, m_hw))
        else:
            print(
                f"{sz:>8} | {sw_str:>17} | {sw_med:>12} | "
                f"{m_sw.cpb:>9.2f} | {m_sw.throughput_kbs:>9.1f}"
            )

    save_rows_csv(f"bench_{algo.lower()}_{direction.lower()}.csv", rows)


def run_compare_sweep(
    client: Stm32Client,
    direction: str,
    iters: int,
    sizes: list[int],
    sysclk_hz: int = 96_000_000,
) -> None:
    """Compare AES128-GCM (SW/HW), AES256-GCM (SW/HW), and ChaCha20-Poly1305 (SW) into one CSV."""
    rows: list[dict[str, Any]] = []
    targets = [(algo, mode) for algo, modes in SUPPORTED_ALGOS.items() for mode in modes]

    print(f"\n=== PORÓWNANIE AEAD ({direction}, iters={iters}) ===")
    print(f"{'Size [B]':>8} | {'Algorytm + Tryb':>22} | {'avg±std [cyc]':>17} | {'med [cyc]':>11} | {'cyc/B':>8} | {'KB/s':>9}")
    print("-" * 89)

    for sz in sizes:
        for algo, mode in targets:
            pair = measure_one(client, algo, mode, direction, sz, iters, sysclk_hz=sysclk_hz)
            if pair is None:
                return
            res, m = pair
            std_cyc = res.get("std_cyc_x100", 0) / 100.0
            med_cyc = res.get("med_cyc", res["avg_cyc"])
            avg_str = f"{res['avg_cyc']}±{std_cyc:.2f}"
            label = f"{algo} {mode}"
            print(
                f"{sz:>8} | {label:>22} | {avg_str:>17} | {med_cyc:>11} | {m.cpb:>8.2f} | {m.throughput_kbs:>9.1f}"
            )
            rows.append(build_sweep_row(algo, mode, direction, res, m))
        print("-" * 89)

    save_rows_csv(f"bench_compare_{direction.lower()}.csv", rows)


def pack_command(cmd: str) -> tuple[bytes, str]:
    """Trim command, extract expected_cmd token, and append IEEE CRC-32 trailer."""
    clean_cmd = cmd.strip()
    if not clean_cmd:
        raise ValueError("Komenda nie może być pusta.")
    if "\n" in clean_cmd or "\r" in clean_cmd:
        raise ValueError("Komenda UART musi mieścić się w jednej linii.")

    # Resolve expected_cmd before appending '|<CRC>' because single-word commands have no spaces.
    expected_cmd = clean_cmd.split()[0].lower()
    crc = zlib.crc32(clean_cmd.encode("ascii")) & 0xFFFFFFFF
    frame = f"{clean_cmd}|{crc:08X}\n".encode("ascii")
    return frame, expected_cmd


def unpack_response(line: str) -> dict[str, Any]:
    """Strip '@', verify trailing '|<CRC32_HEX8>', and parse the JSON payload."""
    if not line.startswith("@"):
        raise ValueError(f"Oczekiwano ramki z prefiksem '@': {line!r}")

    body = line[1:]
    # Split from the right so any '|' inside error/log strings does not break framing.
    parts = body.rsplit("|", 1)
    if len(parts) != 2:
        raise RuntimeError(f"Brak separatora CRC '|' w odpowiedzi (sprawdź wgrany firmware): {line!r}")

    json_str, crc_hex = parts

    # Check raw hex digits explicitly so int(..., 16) cannot accept '+', '-', '_', or spaces.
    if len(crc_hex) != CRC32_HEX_LEN or any(ch not in HEX_DIGITS for ch in crc_hex):
        raise RuntimeError(f"Nieprawidłowy format CRC (oczekiwano 8 znaków HEX): {crc_hex!r}")

    received_crc = int(crc_hex, 16)
    calculated_crc = zlib.crc32(json_str.encode("utf-8")) & 0xFFFFFFFF
    if calculated_crc != received_crc:
        raise RuntimeError(
            f"Błąd sumy kontrolnej CRC! Oczekiwano {calculated_crc:08X}, otrzymano {received_crc:08X}"
        )

    # Parse JSON only after frame checksum integrity is confirmed.
    try:
        return json.loads(json_str)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Uszkodzony JSON z MCU: {line}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="STM32 Crypto Benchmark CLI")
    parser.add_argument("--port", help="Port COM np. COM5")
    parser.add_argument("--baud", type=int, default=115200)
    args = parser.parse_args()

    try:
        port = pick_serial_port(args.port)
        with Stm32Client(port, args.baud) as client:
            while True:
                print("\n--- STM32 Crypto Benchmark ---")
                print("1) Ping STM32")
                print("2) Uruchom testy (TEST ALL)")
                print("3) Pojedynczy benchmark")
                print("4) Seria rozmiarów (wybrany algorytm)")
                print("5) Porównanie wszystkich algorytmów (AES128/AES256/ChaCha20)")
                print("0) Wyjście")
                cmd_choice = input("Wybór: ").strip()

                if cmd_choice == "0":
                    break
                elif cmd_choice == "1":
                    print(client.send_command("PING", timeout_s=2.0))
                elif cmd_choice == "2":
                    res = client.send_command("TEST ALL", timeout_s=20.0, show_logs=True)
                    print("Wynik testów:", res)
                elif cmd_choice == "3":
                    algo = input("Algorytm [AES128_GCM/AES256_GCM/CHACHA20_POLY1305]: ").strip().upper() or "AES128_GCM"
                    allowed_modes = SUPPORTED_ALGOS.get(algo, ("SW", "HW"))
                    default_mode = allowed_modes[-1]
                    mode = input(f"Tryb [{'/'.join(allowed_modes)}, domyślnie {default_mode}]: ").strip().upper() or default_mode
                    direction = input("Kierunek [ENC/DEC]: ").strip().upper() or "ENC"
                    sz = int(input("Rozmiar [0..65536]: ").strip() or "4096")
                    iters = int(input(f"Iteracje [1..{MAX_ITERS}, domyślnie {DEFAULT_ITERS}]: ").strip() or str(DEFAULT_ITERS))
                    if not 1 <= iters <= MAX_ITERS:
                        print(f"Błąd: liczba iteracji musi mieścić się w zakresie 1..{MAX_ITERS}.")
                        continue
                    timeout_s = max(15.0, iters * 0.6 + 5.0)
                    res = client.send_command(f"BENCH {algo} {mode} {direction} {sz} {iters}", timeout_s=timeout_s)
                    if res.get("status") == "ok":
                        m = calc_metrics(res)
                        ovh = res.get("ovh_cyc", 0)
                        med_cyc = res.get("med_cyc", res["avg_cyc"])
                        std_cyc = res.get("std_cyc_x100", 0) / 100.0
                        med_us = res.get("med_us", res["avg_us"])
                        std_us = res.get("std_us_x100", 0) / 100.0
                        print(
                            f"OK: min/med/avg/max={res['min_cyc']}/{med_cyc}/{res['avg_cyc']}/{res['max_cyc']} cyc "
                            f"(std={std_cyc:.2f}, ovh={ovh}), "
                            f"{res['avg_us']} us (med={med_us}, std={std_us:.2f}), "
                            f"{m.cpb:.2f} cyc/B, {m.throughput_kbs:.1f} KB/s"
                        )
                    else:
                        print("Błąd:", res)
                elif cmd_choice == "4":
                    algo = input("Algorytm [AES128_GCM/AES256_GCM/CHACHA20_POLY1305]: ").strip().upper() or "AES128_GCM"
                    direction = input("Kierunek [ENC/DEC]: ").strip().upper() or "ENC"
                    profile = input("Zestaw [1=16..4096 B, 2=16..65536 B, domyślnie 1]: ").strip() or "1"
                    sizes = EXTENDED_SIZES if profile == "2" else GUIDELINE_SIZES
                    iters = int(input(f"Iteracje na rozmiar [1..{MAX_ITERS}, domyślnie {DEFAULT_ITERS}]: ").strip() or str(DEFAULT_ITERS))
                    if not 1 <= iters <= MAX_ITERS:
                        print(f"Błąd: liczba iteracji musi mieścić się w zakresie 1..{MAX_ITERS}.")
                        continue
                    run_sweep(client, algo, direction, iters, sizes)
                elif cmd_choice == "5":
                    direction = input("Kierunek [ENC/DEC]: ").strip().upper() or "ENC"
                    profile = input("Zestaw [1=16..4096 B, 2=16..65536 B, domyślnie 1]: ").strip() or "1"
                    sizes = EXTENDED_SIZES if profile == "2" else GUIDELINE_SIZES
                    iters = int(input(f"Iteracje na rozmiar [1..{MAX_ITERS}, domyślnie {DEFAULT_ITERS}]: ").strip() or str(DEFAULT_ITERS))
                    if not 1 <= iters <= MAX_ITERS:
                        print(f"Błąd: liczba iteracji musi mieścić się w zakresie 1..{MAX_ITERS}.")
                        continue
                    run_compare_sweep(client, direction, iters, sizes)
                else:
                    print("Nieznana opcja.")
    except (RuntimeError, TimeoutError, ValueError, serial.SerialException) as exc:
        print(f"Błąd: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
