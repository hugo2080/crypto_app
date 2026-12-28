"""Interactive console interface built on top of the UI-agnostic crypto_core backend."""

import argparse
import sys

import serial

from crypto_core import (
    DEFAULT_ITERS,
    EXTENDED_SIZES,
    GUIDELINE_SIZES,
    MAX_ITERS,
    SUPPORTED_ALGOS,
    McuInfo,
    Stm32Client,
    SweepPoint,
    calc_metrics,
    find_stlink_port,
    list_serial_ports,
    run_compare_sweep,
    run_sweep,
    save_csv,
    unscale_std_cyc,
    unscale_std_us,
)


def pick_serial_port(cli_port: str | None) -> str:
    """Return CLI port if provided, auto-pick single ST-Link VCP, or prompt the user."""
    if cli_port:
        return cli_port

    ports = list_serial_ports()
    if not ports:
        raise RuntimeError("Brak dostępnych portów COM. Podłącz płytkę NUCLEO.")

    st_port = find_stlink_port(ports)
    if st_port is not None:
        print(f"Wykryto ST-Link: {st_port.device} ({st_port.description})")
        return st_port.device

    print("Dostępne porty COM:")
    for idx, p in enumerate(ports, start=1):
        tag = " [ST-Link]" if p.is_stlink else ""
        print(f"  {idx}) {p.device} - {p.description}{tag}")

    choice = int(input("Wybierz numer portu: ").strip())
    if not 1 <= choice <= len(ports):
        raise ValueError(f"Nieprawidłowy numer portu: {choice}")
    return ports[choice - 1].device


def prompt_sweep_params() -> tuple[str, list[int], int] | None:
    """Prompt for direction, payload profile, and iteration count; return None if invalid."""
    direction = input("Kierunek [ENC/DEC]: ").strip().upper() or "ENC"
    profile = input("Zestaw [1=16..4096 B, 2=16..65536 B, domyślnie 1]: ").strip() or "1"
    sizes = EXTENDED_SIZES if profile == "2" else GUIDELINE_SIZES
    iters = int(
        input(f"Iteracje na rozmiar [1..{MAX_ITERS}, domyślnie {DEFAULT_ITERS}]: ").strip()
        or str(DEFAULT_ITERS)
    )
    if not 1 <= iters <= MAX_ITERS:
        print(f"Błąd: liczba iteracji musi mieścić się w zakresie 1..{MAX_ITERS}.")
        return None
    return direction, sizes, iters


def prompt_save_csv(default_filename: str, points: list[SweepPoint]) -> None:
    """Ask user whether to export collected SweepPoint rows to CSV."""
    if not points:
        return
    save = input("\nZapisać wyniki do CSV? [t/N]: ").strip().lower()
    if save == "t":
        out_path = save_csv(default_filename, [pt.row for pt in points])
        print(f"Zapisano: {out_path}")


def cli_run_sweep(
    client: Stm32Client,
    algo: str,
    direction: str,
    iters: int,
    sizes: list[int],
    mcu_info: McuInfo | None = None,
) -> None:
    """Run one-algorithm sweep via crypto_core and render formatted console table."""
    has_hw = "HW" in SUPPORTED_ALGOS.get(algo, ("SW", "HW"))
    print(f"\n=== SWEEP {algo} ({direction}, iters={iters}) ===")
    if has_hw:
        print(
            f"{'Size [B]':>8} | {'SW avg±std [cyc]':>17} | {'SW med [cyc]':>12} | "
            f"{'HW avg±std [cyc]':>16} | {'HW med [cyc]':>12} | {'SW KiB/s':>9} | {'HW KiB/s':>9} | {'Speedup':>7}"
        )
        print("-" * 111)
    else:
        print(
            f"{'Size [B]':>8} | {'SW avg±std [cyc]':>17} | {'SW med [cyc]':>12} | "
            f"{'SW cyc/B':>9} | {'SW KiB/s':>9}"
        )
        print("-" * 67)

    sw_pending: dict[int, SweepPoint] = {}

    def on_point(_step: int, _total: int, pt: SweepPoint) -> None:
        r = pt.response
        std_cyc = unscale_std_cyc(r)
        med_cyc = r.get("med_cyc", r["avg_cyc"])
        val_str = f"{r['avg_cyc']}±{std_cyc:.2f}"

        if not has_hw:
            print(
                f"{pt.size:>8} | {val_str:>17} | {med_cyc:>12} | "
                f"{pt.metrics.cpb:>9.2f} | {pt.metrics.throughput_kbs:>9.1f}"
            )
            return

        if pt.mode == "SW":
            sw_pending[pt.size] = pt
            return

        sw_pt = sw_pending.pop(pt.size)
        r_sw = sw_pt.response
        sw_std = unscale_std_cyc(r_sw)
        sw_med = r_sw.get("med_cyc", r_sw["avg_cyc"])
        sw_str = f"{r_sw['avg_cyc']}±{sw_std:.2f}"
        speedup = (r_sw["avg_cyc"] / r["avg_cyc"]) if r["avg_cyc"] > 0 else 0.0
        print(
            f"{pt.size:>8} | {sw_str:>17} | {sw_med:>12} | "
            f"{val_str:>16} | {med_cyc:>12} | "
            f"{sw_pt.metrics.throughput_kbs:>9.1f} | {pt.metrics.throughput_kbs:>9.1f} | {speedup:>6.2f}x"
        )

    points = run_sweep(
        client, algo, direction, iters, sizes, mcu_info=mcu_info, on_point=on_point
    )
    prompt_save_csv(f"bench_{algo.lower()}_{direction.lower()}.csv", points)


def cli_run_compare(
    client: Stm32Client,
    direction: str,
    iters: int,
    sizes: list[int],
    mcu_info: McuInfo | None = None,
) -> None:
    """Run all supported AEAD benchmarks via crypto_core and render comparison table."""
    print(f"\n=== PORÓWNANIE AEAD ({direction}, iters={iters}) ===")
    print(
        f"{'Size [B]':>8} | {'Algorytm + Tryb':>22} | {'avg±std [cyc]':>17} | "
        f"{'med [cyc]':>11} | {'cyc/B':>8} | {'KiB/s':>9}"
    )
    print("-" * 89)

    targets_per_size = sum(len(modes) for modes in SUPPORTED_ALGOS.values())

    def on_point(step: int, _total: int, pt: SweepPoint) -> None:
        r = pt.response
        std_cyc = unscale_std_cyc(r)
        med_cyc = r.get("med_cyc", r["avg_cyc"])
        avg_str = f"{r['avg_cyc']}±{std_cyc:.2f}"
        label = f"{pt.algo} {pt.mode}"
        print(
            f"{pt.size:>8} | {label:>22} | {avg_str:>17} | {med_cyc:>11} | "
            f"{pt.metrics.cpb:>8.2f} | {pt.metrics.throughput_kbs:>9.1f}"
        )
        if step % targets_per_size == 0:
            print("-" * 89)

    points = run_compare_sweep(
        client, direction, iters, sizes, mcu_info=mcu_info, on_point=on_point
    )
    prompt_save_csv(f"bench_compare_{direction.lower()}.csv", points)


def main() -> int:
    """CLI entrypoint parsing serial options and running the interactive menu."""
    parser = argparse.ArgumentParser(description="STM32 Crypto Benchmark CLI")
    parser.add_argument("--port", help="Port COM np. COM5")
    parser.add_argument("--baud", type=int, default=115200)
    args = parser.parse_args()

    try:
        port = pick_serial_port(args.port)
        with Stm32Client(port, args.baud) as client:
            mcu_info: McuInfo | None = None

            def ensure_mcu_info() -> McuInfo:
                nonlocal mcu_info
                if mcu_info is None:
                    ping_res = client.ping()
                    if ping_res.get("status") == "ok":
                        mcu_info = McuInfo.from_ping(ping_res)
                    else:
                        raise RuntimeError(f"Nieprawidłowa odpowiedź PING: {ping_res}")
                return mcu_info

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
                    ping_res = client.ping()
                    if ping_res.get("status") == "ok":
                        mcu_info = McuInfo.from_ping(ping_res)
                    print(ping_res)
                elif cmd_choice == "2":
                    res = client.run_tests("ALL", on_log=print)
                    print("Wynik testów:", res)
                elif cmd_choice == "3":
                    info = ensure_mcu_info()
                    algo = (
                        input("Algorytm [AES128_GCM/AES256_GCM/CHACHA20_POLY1305]: ").strip().upper()
                        or "AES128_GCM"
                    )
                    allowed_modes = SUPPORTED_ALGOS.get(algo, ("SW", "HW"))
                    default_mode = allowed_modes[-1]
                    mode = (
                        input(f"Tryb [{'/'.join(allowed_modes)}, domyślnie {default_mode}]: ").strip().upper()
                        or default_mode
                    )
                    direction = input("Kierunek [ENC/DEC]: ").strip().upper() or "ENC"
                    sz = int(input("Rozmiar [0..65536]: ").strip() or "4096")
                    iters = int(
                        input(f"Iteracje [1..{MAX_ITERS}, domyślnie {DEFAULT_ITERS}]: ").strip()
                        or str(DEFAULT_ITERS)
                    )
                    if not 1 <= iters <= MAX_ITERS:
                        print(f"Błąd: liczba iteracji musi mieścić się w zakresie 1..{MAX_ITERS}.")
                        continue

                    res = client.run_bench(algo, mode, direction, sz, iters, on_log=print)
                    if res.get("status") == "ok":
                        m = calc_metrics(res, sysclk_hz=info.sysclk_hz)
                        ovh = res.get("ovh_cyc", 0)
                        med_cyc = res.get("med_cyc", res["avg_cyc"])
                        std_cyc = unscale_std_cyc(res)
                        med_us = res.get("med_us", res["avg_us"])
                        std_us = unscale_std_us(res)
                        print(
                            f"OK: min/med/avg/max={res['min_cyc']}/{med_cyc}/{res['avg_cyc']}/{res['max_cyc']} cyc "
                            f"(std={std_cyc:.2f}, ovh={ovh}), "
                            f"{res['avg_us']} us (med={med_us}, std={std_us:.2f}), "
                            f"{m.cpb:.2f} cyc/B, {m.throughput_kbs:.1f} KiB/s"
                        )
                    else:
                        print("Błąd:", res)
                elif cmd_choice == "4":
                    info = ensure_mcu_info()
                    algo = (
                        input("Algorytm [AES128_GCM/AES256_GCM/CHACHA20_POLY1305]: ").strip().upper()
                        or "AES128_GCM"
                    )
                    params = prompt_sweep_params()
                    if params is not None:
                        direction, sizes, iters = params
                        cli_run_sweep(client, algo, direction, iters, sizes, mcu_info=info)
                elif cmd_choice == "5":
                    info = ensure_mcu_info()
                    params = prompt_sweep_params()
                    if params is not None:
                        direction, sizes, iters = params
                        cli_run_compare(client, direction, iters, sizes, mcu_info=info)
                else:
                    print("Nieznana opcja.")
    except (RuntimeError, TimeoutError, ValueError, serial.SerialException) as exc:
        print(f"Błąd: {exc}", file=sys.stderr)
        return 1

    return 0
