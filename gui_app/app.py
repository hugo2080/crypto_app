"""Main CustomTkinter window for the STM32U385 / wolfCrypt benchmark GUI."""

from collections.abc import Callable
from datetime import datetime
import queue
import re
import threading
import time
from tkinter import filedialog, messagebox, ttk
from typing import Any

import customtkinter as ctk
import serial

from crypto_core import (
    DEFAULT_ITERS,
    DEFAULT_SYSCLK_HZ,
    DEFAULT_WARMUP,
    EXTENDED_SIZES,
    GUIDELINE_SIZES,
    MAX_ITERS,
    MAX_SIZE,
    MIN_SIZE,
    SUPPORTED_ALGOS,
    TEST_SCOPES,
    CancelledError,
    McuInfo,
    ProtocolError,
    SerialPortInfo,
    Stm32Client,
    SweepPoint,
    build_sweep_row,
    calc_metrics,
    compute_speedup_map,
    find_stlink_port,
    list_serial_ports,
    load_csv,
    packet_from_mcu_response,
    run_matrix,
    save_csv,
    sweep_point_from_csv_row,
    unscale_std_cyc,
)
from gui_app.charts import BenchmarkChartPanel
from gui_app.demo_view import CommunicationDemoTab
from gui_app.theme import (
    ALGO_SHORT_LABEL,
    COLORS,
    FONT_FAMILY,
    LOG_TAG_COLORS,
    MONO_FAMILY,
    TEST_SCOPE_DESCRIPTIONS,
    TREEVIEW_PALETTES,
    format_int,
    format_speedup,
    parse_size_list,
    pick_color,
)

RUN_SINGLE = "Pojedynczy"
RUN_SWEEP = "Seria (1 alg.)"
RUN_COMPARE = "Porównanie"

SIZE_PROFILE_STD = "16..4096 B"
SIZE_PROFILE_EXT = "16..65536 B"
SIZE_PROFILE_CUSTOM = "Własne"

TABLE_COLUMNS: list[tuple[str, str, int, str, bool]] = [
    ("algo", "Algorytm", 140, "w", False),
    ("mode", "Tryb", 52, "center", False),
    ("dir", "Kier.", 50, "center", False),
    ("size", "Rozm. [B]", 80, "e", True),
    ("iters", "N", 48, "e", True),
    ("min_cyc", "min [cyc]", 88, "e", True),
    ("med_cyc", "med [cyc]", 88, "e", True),
    ("avg_cyc", "avg [cyc]", 88, "e", True),
    ("max_cyc", "max [cyc]", 88, "e", True),
    ("std_cyc", "std [cyc]", 78, "e", True),
    ("avg_us", "avg [µs]", 78, "e", True),
    ("cpb", "cyc/B", 74, "e", True),
    ("kbs", "KiB/s", 84, "e", True),
    ("speedup", "Speedup", 74, "e", True),
    ("ovh_cyc", "OVH", 54, "e", True),
]


class CryptoBenchmarkApp(ctk.CTk):
    """Desktop GUI built strictly on top of the UI-agnostic crypto_core package."""

    def __init__(self) -> None:
        super().__init__()

        self._appearance = "dark"
        ctk.set_appearance_mode(self._appearance)
        ctk.set_default_color_theme("blue")

        self.title("crypto_app")
        self.geometry("1400x880")
        self.minsize(1100, 700)
        self.configure(fg_color=COLORS["bg"])

        # Serial/backend state
        self._client: Stm32Client | None = None
        self._mcu_info: McuInfo | None = None
        self._ports: list[SerialPortInfo] = []
        self._port_map: dict[str, SerialPortInfo] = {}

        # Measurement state
        self._points: list[SweepPoint] = []
        self._point_index: dict[tuple[str, str, str, int], int] = {}
        self._sort_col: str | None = None
        self._sort_reverse = False

        # Background worker & event queue
        self._events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._worker_thread: threading.Thread | None = None
        self._cancel_event = threading.Event()
        self._is_running = False
        self._run_started_at: float | None = None
        self._closing = False
        self._poll_job: str | None = None

        # Log buffer for filtering
        self._log_entries: list[tuple[str, str, str]] = []  # (timestamp, level, message)

        # Build UI
        self._style = ttk.Style(self)
        self._build_header()
        self._build_mcu_strip()
        self._build_tabs()
        self._build_status_bar()

        self._apply_ttk_theme()
        self._apply_textbox_tags()
        self._refresh_ports()
        self._update_controls_state()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll_job = self.after(50, self._poll_events)

    # ------------------------------------------------------------------
    # Top connection bar and live MCU metadata strip
    # ------------------------------------------------------------------
    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, fg_color=COLORS["surface"], corner_radius=10)
        header.pack(fill="x", padx=12, pady=(10, 6))

        title_wrap = ctk.CTkFrame(header, fg_color="transparent")
        title_wrap.pack(side="left", padx=(14, 16), pady=8)
        ctk.CTkLabel(
            title_wrap,
            text="crypto_app",
            font=(FONT_FAMILY, 16, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w")

        conn_wrap = ctk.CTkFrame(header, fg_color="transparent")
        conn_wrap.pack(side="left", fill="x", expand=True, pady=8)

        ctk.CTkLabel(conn_wrap, text="Port:", font=(FONT_FAMILY, 12), text_color=COLORS["text_muted"]).pack(
            side="left", padx=(0, 6)
        )
        self._port_var = ctk.StringVar(value="")
        self._port_menu = ctk.CTkOptionMenu(
            conn_wrap,
            variable=self._port_var,
            values=["Brak portów"],
            width=260,
            dynamic_resizing=False,
            fg_color=COLORS["accent"],
            button_color=COLORS["accent_btn"],
            button_hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
            font=(FONT_FAMILY, 12),
        )
        self._port_menu.pack(side="left", padx=(0, 6))

        self._refresh_btn = ctk.CTkButton(
            conn_wrap,
            text="Odśwież",
            width=78,
            command=self._refresh_ports,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            text_color_disabled=COLORS["neutral_disabled_text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 12),
        )
        self._refresh_btn.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(conn_wrap, text="Baud:", font=(FONT_FAMILY, 12), text_color=COLORS["text_muted"]).pack(
            side="left", padx=(0, 6)
        )
        self._baud_var = ctk.StringVar(value="115200")
        self._baud_menu = ctk.CTkOptionMenu(
            conn_wrap,
            variable=self._baud_var,
            values=["9600", "57600", "115200", "230400", "460800", "921600"],
            width=96,
            fg_color=COLORS["accent"],
            button_color=COLORS["accent_btn"],
            button_hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
            font=(FONT_FAMILY, 12),
        )
        self._baud_menu.pack(side="left", padx=(0, 10))

        self._connect_btn = ctk.CTkButton(
            conn_wrap,
            text="Połącz",
            width=96,
            command=self._toggle_connection,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
            font=(FONT_FAMILY, 12, "bold"),
        )
        self._connect_btn.pack(side="left", padx=(0, 6))

        self._ping_btn = ctk.CTkButton(
            conn_wrap,
            text="PING",
            width=66,
            command=self._start_ping,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            text_color_disabled=COLORS["neutral_disabled_text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 12, "bold"),
        )
        self._ping_btn.pack(side="left", padx=(0, 12))

        self._conn_badge = ctk.CTkLabel(
            conn_wrap,
            text="● Rozłączono",
            font=(FONT_FAMILY, 12, "bold"),
            text_color=COLORS["text_muted"],
        )
        self._conn_badge.pack(side="left", padx=(0, 8))

        self._theme_var = ctk.StringVar(value="Ciemny")
        self._theme_switch = ctk.CTkSegmentedButton(
            header,
            values=["Ciemny", "Jasny"],
            variable=self._theme_var,
            command=self._on_theme_change,
            width=120,
            font=(FONT_FAMILY, 12),
        )
        self._theme_switch.pack(side="right", padx=14, pady=8)

    def _build_mcu_strip(self) -> None:
        strip = ctk.CTkFrame(self, fg_color=COLORS["surface_alt"], corner_radius=8)
        strip.pack(fill="x", padx=12, pady=(0, 6))

        self._mcu_badges: dict[str, ctk.CTkLabel] = {}
        fields = [
            ("mcu", "MCU: —"),
            ("sysclk", "SYSCLK: —"),
            ("dwt_ovh", "DWT OVH: —"),
            ("buf_cap", "Buf: —"),
            ("max_iters", "Max N: —"),
            ("armasm", "ARMASM: —"),
            ("ramfunc", "RAMFUNC: —"),
            ("tables_in_ram", "Tablice RAM: —"),
            ("proto_crc", "CRC-32: —"),
        ]
        for key, text in fields:
            lbl = ctk.CTkLabel(
                strip,
                text=text,
                font=(MONO_FAMILY, 11),
                fg_color=COLORS["neutral_bg"],
                text_color=COLORS["text_muted"],
                corner_radius=6,
                padx=8,
                pady=3,
            )
            lbl.pack(side="left", padx=(8 if key == "mcu" else 4, 4), pady=5)
            self._mcu_badges[key] = lbl

    # ------------------------------------------------------------------
    # Main tabview
    # ------------------------------------------------------------------
    def _build_tabs(self) -> None:
        self._tabs = ctk.CTkTabview(
            self,
            fg_color=COLORS["bg"],
            segmented_button_selected_color=COLORS["accent"],
            segmented_button_selected_hover_color=COLORS["accent_hover"],
            command=self._on_tab_changed,
        )
        self._tabs.pack(fill="both", expand=True, padx=12, pady=(0, 4))

        self._tab_bench = self._tabs.add("Benchmark")
        self._tab_charts = self._tabs.add("Wykresy")
        self._tab_tests = self._tabs.add("Testy MCU")
        self._tab_comm = self._tabs.add("Komunikacja")
        self._tab_logs = self._tabs.add("Logi")

        self._build_bench_tab()
        self._build_charts_tab()
        self._build_tests_tab()
        self._build_comm_tab()
        self._build_logs_tab()

    # --- Tab 1: Benchmark ---
    def _build_bench_tab(self) -> None:
        self._tab_bench.grid_columnconfigure(0, weight=0, minsize=320)
        self._tab_bench.grid_columnconfigure(1, weight=1)
        self._tab_bench.grid_rowconfigure(0, weight=1)

        # Left control panel
        controls = ctk.CTkScrollableFrame(
            self._tab_bench,
            width=308,
            fg_color=COLORS["surface"],
            corner_radius=10,
            label_text="Konfiguracja pomiaru",
            label_font=(FONT_FAMILY, 13, "bold"),
        )
        controls.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=4)

        self._add_field_label(controls, "Tryb uruchomienia")
        self._run_mode_var = ctk.StringVar(value=RUN_COMPARE)
        self._run_mode_seg = ctk.CTkSegmentedButton(
            controls,
            values=[RUN_SINGLE, RUN_SWEEP, RUN_COMPARE],
            variable=self._run_mode_var,
            command=lambda _v: self._on_run_mode_change(),
            font=(FONT_FAMILY, 11),
        )
        self._run_mode_seg.pack(fill="x", padx=8, pady=(0, 10))

        self._add_field_label(controls, "Algorytm AEAD")
        self._algo_var = ctk.StringVar(value="AES128_GCM")
        self._algo_menu = ctk.CTkOptionMenu(
            controls,
            variable=self._algo_var,
            values=list(SUPPORTED_ALGOS.keys()),
            command=lambda _v: self._on_algo_change(),
            font=(FONT_FAMILY, 12),
        )
        self._algo_menu.pack(fill="x", padx=8, pady=(0, 10))

        self._add_field_label(controls, "Tryb implementacji")
        self._hw_mode_var = ctk.StringVar(value="HW")
        self._hw_mode_seg = ctk.CTkSegmentedButton(
            controls,
            values=["SW", "HW"],
            variable=self._hw_mode_var,
            font=(FONT_FAMILY, 12),
        )
        self._hw_mode_seg.pack(fill="x", padx=8, pady=(0, 10))

        self._add_field_label(controls, "Kierunek operacji")
        self._dir_var = ctk.StringVar(value="ENC + DEC")
        self._dir_seg = ctk.CTkSegmentedButton(
            controls,
            values=["ENC", "DEC", "ENC + DEC"],
            variable=self._dir_var,
            font=(FONT_FAMILY, 12),
        )
        self._dir_seg.pack(fill="x", padx=8, pady=(0, 10))

        # Single size block
        self._single_size_frame = ctk.CTkFrame(controls, fg_color="transparent")
        self._add_field_label(self._single_size_frame, "Rozmiar danych [B] (0..65536)")
        self._single_size_var = ctk.StringVar(value="4096")
        self._single_size_entry = ctk.CTkEntry(
            self._single_size_frame,
            textvariable=self._single_size_var,
            font=(MONO_FAMILY, 12),
        )
        self._single_size_entry.pack(fill="x", padx=8, pady=(0, 6))

        presets_row1 = ctk.CTkFrame(self._single_size_frame, fg_color="transparent")
        presets_row1.pack(fill="x", padx=8, pady=(0, 3))
        for sz in (16, 64, 256, 1024):
            ctk.CTkButton(
                presets_row1,
                text=str(sz),
                width=58,
                height=26,
                font=(MONO_FAMILY, 11),
                fg_color=COLORS["neutral_bg"],
                text_color=COLORS["text"],
                hover_color=COLORS["border"],
                command=lambda v=sz: self._single_size_var.set(str(v)),
            ).pack(side="left", expand=True, padx=2)

        presets_row2 = ctk.CTkFrame(self._single_size_frame, fg_color="transparent")
        presets_row2.pack(fill="x", padx=8, pady=(0, 8))
        for sz in (0, 4096, 16384, 65536):
            ctk.CTkButton(
                presets_row2,
                text=str(sz),
                width=58,
                height=26,
                font=(MONO_FAMILY, 11),
                fg_color=COLORS["neutral_bg"],
                text_color=COLORS["text"],
                hover_color=COLORS["border"],
                command=lambda v=sz: self._single_size_var.set(str(v)),
            ).pack(side="left", expand=True, padx=2)

        # Sweep size profile block
        self._sweep_size_frame = ctk.CTkFrame(controls, fg_color="transparent")
        self._add_field_label(self._sweep_size_frame, "Zestaw rozmiarów [B]")
        self._size_profile_var = ctk.StringVar(value=SIZE_PROFILE_STD)
        self._size_profile_seg = ctk.CTkSegmentedButton(
            self._sweep_size_frame,
            values=[SIZE_PROFILE_STD, SIZE_PROFILE_EXT, SIZE_PROFILE_CUSTOM],
            variable=self._size_profile_var,
            command=lambda _v: self._on_size_profile_change(),
            font=(FONT_FAMILY, 11),
        )
        self._size_profile_seg.pack(fill="x", padx=8, pady=(0, 6))

        self._sizes_list_var = ctk.StringVar(value=", ".join(str(s) for s in GUIDELINE_SIZES))
        self._sizes_list_entry = ctk.CTkEntry(
            self._sweep_size_frame,
            textvariable=self._sizes_list_var,
            font=(MONO_FAMILY, 11),
        )
        self._sizes_list_entry.pack(fill="x", padx=8, pady=(0, 8))

        # Iterations & warmup
        params_row = ctk.CTkFrame(controls, fg_color="transparent")
        params_row.pack(fill="x", padx=8, pady=(2, 2))
        params_row.grid_columnconfigure(0, weight=1)
        params_row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            params_row, text=f"Iteracje N (1..{MAX_ITERS})", font=(FONT_FAMILY, 11), text_color=COLORS["text_muted"]
        ).grid(row=0, column=0, sticky="w", padx=(0, 4))
        ctk.CTkLabel(
            params_row, text="Warmup (domyśl. 2)", font=(FONT_FAMILY, 11), text_color=COLORS["text_muted"]
        ).grid(row=0, column=1, sticky="w", padx=(4, 0))

        self._iters_var = ctk.StringVar(value=str(DEFAULT_ITERS))
        self._iters_entry = ctk.CTkEntry(params_row, textvariable=self._iters_var, font=(MONO_FAMILY, 12))
        self._iters_entry.grid(row=1, column=0, sticky="ew", padx=(0, 4), pady=(2, 0))
        self._iters_var.trace_add("write", lambda *_a: self._update_iters_hint())

        self._warmup_var = ctk.StringVar(value=str(DEFAULT_WARMUP))
        self._warmup_entry = ctk.CTkEntry(params_row, textvariable=self._warmup_var, font=(MONO_FAMILY, 12))
        self._warmup_entry.grid(row=1, column=1, sticky="ew", padx=(4, 0), pady=(2, 0))

        self._iters_hint = ctk.CTkLabel(
            controls,
            text="Metodologia: zalecane N ≥ 100",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
        )
        self._iters_hint.pack(anchor="w", padx=8, pady=(2, 8))

        self._keep_prev_var = ctk.BooleanVar(value=True)
        self._keep_prev_cb = ctk.CTkCheckBox(
            controls,
            text="Zachowaj poprzednie wyniki (nadpisuj ten sam punkt)",
            variable=self._keep_prev_var,
            font=(FONT_FAMILY, 11),
        )
        self._keep_prev_cb.pack(anchor="w", padx=8, pady=(0, 12))

        self._run_btn = ctk.CTkButton(
            controls,
            text="Uruchom benchmark",
            height=38,
            command=self._start_benchmark,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
            font=(FONT_FAMILY, 13, "bold"),
        )
        self._run_btn.pack(fill="x", padx=8, pady=(0, 6))

        self._cancel_bench_btn = ctk.CTkButton(
            controls,
            text="Anuluj",
            height=32,
            command=self._request_cancel,
            fg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["danger_disabled_text"],
            font=(FONT_FAMILY, 12, "bold"),
        )
        self._cancel_bench_btn.pack(fill="x", padx=8, pady=(0, 10))

        ctk.CTkLabel(
            controls,
            text="Konfiguracja pomiaru: -O0, PRIMASK=1, DWT->CYCCNT, ICACHE 2-way.",
            font=(FONT_FAMILY, 10),
            text_color=COLORS["text_muted"],
            wraplength=270,
            justify="left",
        ).pack(anchor="w", padx=8, pady=(4, 4))

        # Place size frame initially
        self._on_run_mode_change(refresh_state=False)
        self._on_size_profile_change()

        # Right results pane
        right = ctk.CTkFrame(self._tab_bench, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew", pady=4)
        right.grid_rowconfigure(2, weight=1)
        right.grid_columnconfigure(0, weight=1)

        # KPI cards row
        kpi_row = ctk.CTkFrame(right, fg_color="transparent")
        kpi_row.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        for col in range(4):
            kpi_row.grid_columnconfigure(col, weight=1, uniform="kpi")

        self._kpi_points = self._create_kpi_card(kpi_row, 0, "Zebrane punkty", "0")
        self._kpi_peak_kbs = self._create_kpi_card(kpi_row, 1, "Maks. przepustowość", "—")
        self._kpi_best_speedup = self._create_kpi_card(kpi_row, 2, "Maks. speedup HW/SW", "—")
        self._kpi_last_cpb = self._create_kpi_card(kpi_row, 3, "Ostatni koszt [cyc/B]", "—")

        # Progress bar card
        prog_card = ctk.CTkFrame(right, fg_color=COLORS["surface"], corner_radius=8)
        prog_card.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        prog_top = ctk.CTkFrame(prog_card, fg_color="transparent")
        prog_top.pack(fill="x", padx=12, pady=(7, 3))
        self._progress_label = ctk.CTkLabel(
            prog_top,
            text="Gotowy do pomiaru",
            font=(FONT_FAMILY, 12),
            text_color=COLORS["text"],
        )
        self._progress_label.pack(side="left")
        self._progress_pct = ctk.CTkLabel(
            prog_top,
            text="0%",
            font=(MONO_FAMILY, 11, "bold"),
            text_color=COLORS["text_muted"],
        )
        self._progress_pct.pack(side="right")

        self._progress_bar = ctk.CTkProgressBar(prog_card, height=8)
        self._progress_bar.pack(fill="x", padx=12, pady=(0, 9))
        self._progress_bar.set(0.0)

        # Results table card
        table_card = ctk.CTkFrame(right, fg_color=COLORS["surface"], corner_radius=10)
        table_card.grid(row=2, column=0, sticky="nsew")
        table_card.grid_rowconfigure(0, weight=1)
        table_card.grid_columnconfigure(0, weight=1)

        col_ids = [c[0] for c in TABLE_COLUMNS]
        self._tree = ttk.Treeview(
            table_card,
            columns=col_ids,
            show="headings",
            selectmode="browse",
            style="Bench.Treeview",
        )
        for col_id, heading, width, anchor, _is_num in TABLE_COLUMNS:
            self._tree.heading(
                col_id,
                text=heading,
                command=lambda c=col_id: self._sort_table_by(c),
            )
            self._tree.column(col_id, width=width, minwidth=46, anchor=anchor, stretch=False)

        vsb = ttk.Scrollbar(table_card, orient="vertical", command=self._tree.yview, style="Bench.Vertical.TScrollbar")
        hsb = ttk.Scrollbar(table_card, orient="horizontal", command=self._tree.xview, style="Bench.Horizontal.TScrollbar")
        self._tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self._tree.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=(8, 0))
        vsb.grid(row=0, column=1, sticky="ns", padx=(0, 6), pady=(8, 0))
        hsb.grid(row=1, column=0, sticky="ew", padx=(8, 0), pady=(0, 4))

        # Bottom table toolbar
        tbl_bar = ctk.CTkFrame(table_card, fg_color="transparent")
        tbl_bar.grid(row=2, column=0, columnspan=2, sticky="ew", padx=10, pady=(4, 8))

        self._export_csv_btn = ctk.CTkButton(
            tbl_bar,
            text="Eksportuj CSV",
            width=124,
            command=self._export_csv,
            fg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["success_disabled_text"],
            font=(FONT_FAMILY, 12, "bold"),
        )
        self._export_csv_btn.pack(side="left", padx=(0, 8))

        self._import_csv_btn = ctk.CTkButton(
            tbl_bar,
            text="Wczytaj CSV",
            width=112,
            command=self._import_csv,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            text_color_disabled=COLORS["neutral_disabled_text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 12),
        )
        self._import_csv_btn.pack(side="left", padx=(0, 8))

        self._clear_results_btn = ctk.CTkButton(
            tbl_bar,
            text="Wyczyść wyniki",
            width=118,
            command=self._clear_results,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            text_color_disabled=COLORS["neutral_disabled_text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 12),
        )
        self._clear_results_btn.pack(side="left")

        self._table_info_label = ctk.CTkLabel(
            tbl_bar,
            text="Kliknij nagłówek kolumny, aby posortować.",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
        )
        self._table_info_label.pack(side="right")

    # --- Tab 2: Charts ---
    def _build_charts_tab(self) -> None:
        self._tab_charts.grid_rowconfigure(1, weight=1)
        self._tab_charts.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(self._tab_charts, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(2, 6))

        ctk.CTkLabel(
            top,
            text="Wizualizacja wyników benchmarku (aktualizowana na żywo lub z pliku CSV)",
            font=(FONT_FAMILY, 12),
            text_color=COLORS["text_muted"],
        ).pack(side="left")

        self._chart_import_btn = ctk.CTkButton(
            top,
            text="Wczytaj CSV",
            width=108,
            command=self._import_csv,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 12),
        )
        self._chart_import_btn.pack(side="right", padx=(6, 0))

        self._chart_panel = BenchmarkChartPanel(
            self._tab_charts,
            get_appearance_mode=lambda: self._appearance,
        )
        self._chart_panel.grid(row=1, column=0, sticky="nsew")

    # --- Tab 3: MCU Self-Tests ---
    def _build_tests_tab(self) -> None:
        self._tab_tests.grid_rowconfigure(1, weight=1)
        self._tab_tests.grid_columnconfigure(0, weight=1)

        ctrl = ctk.CTkFrame(self._tab_tests, fg_color=COLORS["surface"], corner_radius=10)
        ctrl.grid(row=0, column=0, sticky="ew", pady=(4, 8))

        row1 = ctk.CTkFrame(ctrl, fg_color="transparent")
        row1.pack(fill="x", padx=14, pady=(12, 6))

        ctk.CTkLabel(row1, text="Zakres testów:", font=(FONT_FAMILY, 12, "bold"), text_color=COLORS["text"]).pack(
            side="left", padx=(0, 10)
        )
        self._test_scope_var = ctk.StringVar(value="ALL")
        self._test_scope_seg = ctk.CTkSegmentedButton(
            row1,
            values=list(TEST_SCOPES),
            variable=self._test_scope_var,
            command=lambda _v: self._update_test_scope_desc(),
            font=(FONT_FAMILY, 12),
        )
        self._test_scope_seg.pack(side="left", padx=(0, 14))

        self._run_tests_btn = ctk.CTkButton(
            row1,
            text="Uruchom testy",
            width=130,
            command=self._start_tests,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
            font=(FONT_FAMILY, 12, "bold"),
        )
        self._run_tests_btn.pack(side="left", padx=(0, 8))

        self._cancel_tests_btn = ctk.CTkButton(
            row1,
            text="Anuluj",
            width=84,
            command=self._request_cancel,
            fg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["danger_disabled_text"],
            font=(FONT_FAMILY, 12, "bold"),
        )
        self._cancel_tests_btn.pack(side="left", padx=(0, 14))

        self._clear_tests_btn = ctk.CTkButton(
            row1,
            text="Wyczyść",
            width=84,
            command=self._clear_test_output,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 12),
        )
        self._clear_tests_btn.pack(side="left")

        self._test_result_badge = ctk.CTkLabel(
            row1,
            text="Oczekiwanie",
            font=(FONT_FAMILY, 13, "bold"),
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text_muted"],
            corner_radius=8,
            padx=14,
            pady=5,
        )
        self._test_result_badge.pack(side="right")

        self._test_desc_label = ctk.CTkLabel(
            ctrl,
            text="",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
            wraplength=980,
            justify="left",
        )
        self._test_desc_label.pack(anchor="w", padx=14, pady=(0, 12))
        self._update_test_scope_desc()

        out_card = ctk.CTkFrame(self._tab_tests, fg_color=COLORS["surface"], corner_radius=10)
        out_card.grid(row=1, column=0, sticky="nsew")
        out_card.grid_rowconfigure(0, weight=1)
        out_card.grid_columnconfigure(0, weight=1)

        self._test_textbox = ctk.CTkTextbox(
            out_card,
            font=(MONO_FAMILY, 12),
            fg_color=COLORS["surface_alt"],
            text_color=COLORS["text"],
            wrap="none",
        )
        self._test_textbox.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        self._test_textbox.configure(state="disabled")

    # --- Tab 4: Communication Presentation (Alice -> UART -> Bob / Eve) ---
    def _build_comm_tab(self) -> None:
        self._tab_comm.grid_rowconfigure(0, weight=1)
        self._tab_comm.grid_columnconfigure(0, weight=1)
        self._demo_tab = CommunicationDemoTab(
            self._tab_comm,
            get_appearance_mode=lambda: self._appearance,
            is_connected=lambda: self._client is not None and self._client.is_open,
            is_busy=lambda: self._is_running,
            get_sysclk_hz=lambda: self._mcu_info.sysclk_hz if self._mcu_info is not None else DEFAULT_SYSCLK_HZ,
            request_stm32_packet=self._start_demo_packet,
            on_log=self._append_log,
        )
        self._demo_tab.grid(row=0, column=0, sticky="nsew")

    # --- Tab 5: Logs ---
    def _build_logs_tab(self) -> None:
        self._tab_logs.grid_rowconfigure(1, weight=1)
        self._tab_logs.grid_columnconfigure(0, weight=1)

        bar = ctk.CTkFrame(self._tab_logs, fg_color=COLORS["surface"], corner_radius=10)
        bar.grid(row=0, column=0, sticky="ew", pady=(4, 8))

        inner = ctk.CTkFrame(bar, fg_color="transparent")
        inner.pack(fill="x", padx=12, pady=8)

        ctk.CTkLabel(inner, text="Filtr:", font=(FONT_FAMILY, 12), text_color=COLORS["text_muted"]).pack(
            side="left", padx=(0, 8)
        )
        self._log_filter_var = ctk.StringVar(value="Wszystkie")
        ctk.CTkSegmentedButton(
            inner,
            values=["Wszystkie", "MCU", "APP", "BŁĘDY"],
            variable=self._log_filter_var,
            command=lambda _v: self._rebuild_log_view(),
            font=(FONT_FAMILY, 12),
        ).pack(side="left", padx=(0, 16))

        self._autoscroll_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            inner,
            text="Auto-przewijanie",
            variable=self._autoscroll_var,
            font=(FONT_FAMILY, 12),
        ).pack(side="left")

        ctk.CTkButton(
            inner,
            text="Wyczyść",
            width=84,
            command=self._clear_logs,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 12),
        ).pack(side="right", padx=(6, 0))

        ctk.CTkButton(
            inner,
            text="Zapisz log",
            width=96,
            command=self._save_logs,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 12),
        ).pack(side="right", padx=(6, 0))

        ctk.CTkButton(
            inner,
            text="Kopiuj",
            width=80,
            command=self._copy_logs,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 12),
        ).pack(side="right")

        log_card = ctk.CTkFrame(self._tab_logs, fg_color=COLORS["surface"], corner_radius=10)
        log_card.grid(row=1, column=0, sticky="nsew")
        log_card.grid_rowconfigure(0, weight=1)
        log_card.grid_columnconfigure(0, weight=1)

        self._log_textbox = ctk.CTkTextbox(
            log_card,
            font=(MONO_FAMILY, 11),
            fg_color=COLORS["surface_alt"],
            text_color=COLORS["text"],
            wrap="none",
        )
        self._log_textbox.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        self._log_textbox.configure(state="disabled")

    # ------------------------------------------------------------------
    # Bottom status bar
    # ------------------------------------------------------------------
    def _build_status_bar(self) -> None:
        bar = ctk.CTkFrame(self, fg_color=COLORS["surface"], height=28, corner_radius=0)
        bar.pack(fill="x", side="bottom")
        self._status_label = ctk.CTkLabel(
            bar,
            text="Gotowy. Wybierz port COM i kliknij „Połącz”.",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
        )
        self._status_label.pack(side="left", padx=14, pady=4)

        self._elapsed_label = ctk.CTkLabel(
            bar,
            text="",
            font=(MONO_FAMILY, 11),
            text_color=COLORS["text_muted"],
        )
        self._elapsed_label.pack(side="right", padx=14, pady=4)

        ctk.CTkLabel(
            bar,
            text="Protokół UART: CMD|CRC32 → @JSON|CRC32",
            font=(MONO_FAMILY, 11),
            text_color=COLORS["text_muted"],
        ).pack(side="right", padx=(0, 18), pady=4)

    # ------------------------------------------------------------------
    # Small UI builders & theme helpers
    # ------------------------------------------------------------------
    def _add_field_label(self, parent: ctk.CTkBaseClass, text: str) -> None:
        ctk.CTkLabel(
            parent,
            text=text,
            font=(FONT_FAMILY, 12, "bold"),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=8, pady=(4, 3))

    def _create_kpi_card(
        self, parent: ctk.CTkFrame, col: int, title: str, value: str
    ) -> ctk.CTkLabel:
        card = ctk.CTkFrame(parent, fg_color=COLORS["surface"], corner_radius=8)
        card.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 4, 0 if col == 3 else 4))
        ctk.CTkLabel(
            card,
            text=title,
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=12, pady=(8, 0))
        val_lbl = ctk.CTkLabel(
            card,
            text=value,
            font=(FONT_FAMILY, 18, "bold"),
            text_color=COLORS["text"],
        )
        val_lbl.pack(anchor="w", padx=12, pady=(0, 8))
        return val_lbl

    def _on_theme_change(self, choice: str) -> None:
        self._appearance = "dark" if choice == "Ciemny" else "light"
        ctk.set_appearance_mode(self._appearance)
        self._apply_ttk_theme()
        self._apply_textbox_tags()
        self._refresh_table()
        self._chart_panel.render()
        self._demo_tab.on_theme_changed()
        self._update_mcu_strip()

    def _apply_ttk_theme(self) -> None:
        pal = TREEVIEW_PALETTES[self._appearance]
        self._style.theme_use("clam")
        self._style.configure(
            "Bench.Treeview",
            background=pal["bg"],
            foreground=pal["fg"],
            fieldbackground=pal["bg"],
            bordercolor=pal["border"],
            borderwidth=0,
            rowheight=26,
            font=(MONO_FAMILY, 10),
        )
        self._style.map(
            "Bench.Treeview",
            background=[("selected", pal["selected_bg"])],
            foreground=[("selected", pal["selected_fg"])],
        )
        self._style.configure(
            "Bench.Treeview.Heading",
            background=pal["heading_bg"],
            foreground=pal["heading_fg"],
            bordercolor=pal["border"],
            relief="flat",
            padding=(6, 6),
            font=(FONT_FAMILY, 10, "bold"),
        )
        self._style.map(
            "Bench.Treeview.Heading",
            background=[("active", pal["heading_active"])],
        )
        for orient in ("Vertical", "Horizontal"):
            self._style.configure(
                f"Bench.{orient}.TScrollbar",
                background=pal["heading_bg"],
                troughcolor=pal["bg"],
                bordercolor=pal["bg"],
                arrowcolor=pal["fg"],
            )
        self._tree.tag_configure("even", background=pal["bg"], foreground=pal["fg"])
        self._tree.tag_configure("odd", background=pal["alt"], foreground=pal["fg"])

    def _apply_textbox_tags(self) -> None:
        colors = LOG_TAG_COLORS[self._appearance]
        for box in (self._log_textbox, self._test_textbox):
            tb = box._textbox
            for tag, hex_color in colors.items():
                tb.tag_configure(tag, foreground=hex_color)

    def _on_tab_changed(self) -> None:
        if self._tabs.get() == "Wykresy":
            self._chart_panel.render_if_dirty()

    # ------------------------------------------------------------------
    # Dynamic form behavior
    # ------------------------------------------------------------------
    def _on_run_mode_change(self, refresh_state: bool = True) -> None:
        mode = self._run_mode_var.get()
        params_row = self._iters_entry.master
        if mode == RUN_SINGLE:
            self._sweep_size_frame.pack_forget()
            self._single_size_frame.pack(fill="x", before=params_row)
            self._dir_seg.configure(values=["ENC", "DEC"])
            if self._dir_var.get() == "ENC + DEC":
                self._dir_var.set("ENC")
        else:
            self._single_size_frame.pack_forget()
            self._sweep_size_frame.pack(fill="x", before=params_row)
            self._dir_seg.configure(values=["ENC", "DEC", "ENC + DEC"])

        if refresh_state:
            self._update_controls_state()

    def _on_algo_change(self) -> None:
        algo = self._algo_var.get()
        allowed = SUPPORTED_ALGOS.get(algo, ("SW", "HW"))
        self._hw_mode_seg.configure(values=list(allowed))
        if self._hw_mode_var.get() not in allowed:
            self._hw_mode_var.set(allowed[0])

    def _on_size_profile_change(self) -> None:
        profile = self._size_profile_var.get()
        if profile == SIZE_PROFILE_STD:
            self._sizes_list_var.set(", ".join(str(s) for s in GUIDELINE_SIZES))
            self._sizes_list_entry.configure(state="disabled")
        elif profile == SIZE_PROFILE_EXT:
            self._sizes_list_var.set(", ".join(str(s) for s in EXTENDED_SIZES))
            self._sizes_list_entry.configure(state="disabled")
        else:
            self._sizes_list_entry.configure(state="normal")

    def _update_iters_hint(self) -> None:
        raw = self._iters_var.get().strip()
        max_n = self._mcu_info.max_iters if self._mcu_info is not None else MAX_ITERS
        try:
            n = int(raw)
        except ValueError:
            self._iters_hint.configure(text=f"Wpisz liczbę całkowitą 1..{max_n}", text_color=COLORS["danger"])
            return
        if not 1 <= n <= max_n:
            self._iters_hint.configure(text=f"Poza zakresem 1..{max_n}", text_color=COLORS["danger"])
        elif n < DEFAULT_ITERS:
            self._iters_hint.configure(
                text="Uwaga: metodologia zaleca N ≥ 100",
                text_color=COLORS["warning"],
            )
        else:
            self._iters_hint.configure(
                text=f"OK (N = {n}, max {max_n})",
                text_color=COLORS["status_ok"],
            )

    def _update_test_scope_desc(self) -> None:
        scope = self._test_scope_var.get()
        self._test_desc_label.configure(text=TEST_SCOPE_DESCRIPTIONS.get(scope, ""))

    def _update_controls_state(self) -> None:
        connected = self._client is not None and self._client.is_open
        running = self._is_running
        run_mode = self._run_mode_var.get()
        lock_conn = connected or running

        self._port_menu.configure(
            state="disabled" if lock_conn else "normal",
            fg_color=COLORS["accent_disabled_bg"] if lock_conn else COLORS["accent"],
            button_color=COLORS["accent_disabled_btn"] if lock_conn else COLORS["accent_btn"],
            text_color_disabled=COLORS["accent_disabled_text"],
        )
        self._baud_menu.configure(
            state="disabled" if lock_conn else "normal",
            fg_color=COLORS["accent_disabled_bg"] if lock_conn else COLORS["accent"],
            button_color=COLORS["accent_disabled_btn"] if lock_conn else COLORS["accent_btn"],
            text_color_disabled=COLORS["accent_disabled_text"],
        )
        self._refresh_btn.configure(
            state="disabled" if lock_conn else "normal",
            fg_color=COLORS["neutral_disabled_bg"] if lock_conn else COLORS["neutral_bg"],
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._connect_btn.configure(
            text="Rozłącz" if connected else "Połącz",
            state="disabled" if running else "normal",
            fg_color=(
                COLORS["neutral_disabled_bg"]
                if (connected and running)
                else COLORS["neutral_bg"]
                if connected
                else COLORS["accent_disabled_bg"]
                if running
                else COLORS["accent"]
            ),
            text_color=COLORS["text"] if connected else "#FFFFFF",
            text_color_disabled=COLORS["neutral_disabled_text"] if connected else COLORS["accent_disabled_text"],
            hover_color=COLORS["border"] if connected else COLORS["accent_hover"],
        )
        ping_enabled = connected and not running
        self._ping_btn.configure(
            state="normal" if ping_enabled else "disabled",
            fg_color=COLORS["neutral_bg"] if ping_enabled else COLORS["neutral_disabled_bg"],
            text_color_disabled=COLORS["neutral_disabled_text"],
        )

        if connected:
            self._conn_badge.configure(
                text=f"● Połączono ({self._client.port})",
                text_color=COLORS["status_ok"],
            )
        else:
            self._conn_badge.configure(text="● Rozłączono", text_color=COLORS["text_muted"])

        # Form selectors
        form_state = "disabled" if running else "normal"
        self._run_mode_seg.configure(state=form_state, text_color_disabled=COLORS["neutral_disabled_text"])
        self._dir_seg.configure(state=form_state, text_color_disabled=COLORS["neutral_disabled_text"])
        self._iters_entry.configure(state=form_state)
        self._warmup_entry.configure(state=form_state)
        self._single_size_entry.configure(state=form_state)
        self._size_profile_seg.configure(state=form_state, text_color_disabled=COLORS["neutral_disabled_text"])
        self._keep_prev_cb.configure(state=form_state)
        if not running and self._size_profile_var.get() == SIZE_PROFILE_CUSTOM:
            self._sizes_list_entry.configure(state="normal")
        else:
            self._sizes_list_entry.configure(state="disabled")

        algo_disabled = running or run_mode == RUN_COMPARE
        self._algo_menu.configure(
            state="disabled" if algo_disabled else "normal",
            fg_color=COLORS["accent_disabled_bg"] if algo_disabled else COLORS["accent"],
            button_color=COLORS["accent_disabled_btn"] if algo_disabled else COLORS["accent_btn"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
        )
        self._hw_mode_seg.configure(
            state="disabled" if (running or run_mode != RUN_SINGLE) else "normal",
            text_color_disabled=COLORS["neutral_disabled_text"],
        )

        # Action buttons
        can_run = connected and not running
        self._run_btn.configure(
            state="normal" if can_run else "disabled",
            fg_color=COLORS["accent"] if can_run else COLORS["accent_disabled_bg"],
            text_color_disabled=COLORS["accent_disabled_text"],
        )
        self._run_tests_btn.configure(
            state="normal" if can_run else "disabled",
            fg_color=COLORS["accent"] if can_run else COLORS["accent_disabled_bg"],
            text_color_disabled=COLORS["accent_disabled_text"],
        )
        for cancel_btn in (self._cancel_bench_btn, self._cancel_tests_btn):
            cancel_btn.configure(
                state="normal" if running else "disabled",
                fg_color=COLORS["danger"] if running else COLORS["danger_disabled_bg"],
                text_color="#FFFFFF",
                text_color_disabled=COLORS["danger_disabled_text"],
            )
        self._test_scope_seg.configure(state=form_state, text_color_disabled=COLORS["neutral_disabled_text"])
        for btn in (self._import_csv_btn, self._chart_import_btn):
            btn.configure(
                state=form_state,
                fg_color=COLORS["neutral_disabled_bg"] if running else COLORS["neutral_bg"],
                text_color_disabled=COLORS["neutral_disabled_text"],
            )
        has_results = not running and bool(self._points)
        self._clear_results_btn.configure(
            state="normal" if has_results else "disabled",
            fg_color=COLORS["neutral_bg"] if has_results else COLORS["neutral_disabled_bg"],
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._export_csv_btn.configure(
            state="normal" if has_results else "disabled",
            fg_color=COLORS["success"] if has_results else COLORS["success_disabled_bg"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["success_disabled_text"],
        )
        self._demo_tab.update_controls_state()

    def _update_mcu_strip(self) -> None:
        info = self._mcu_info
        if info is None:
            defaults = {
                "mcu": "MCU: —",
                "sysclk": "SYSCLK: —",
                "dwt_ovh": "DWT OVH: —",
                "buf_cap": "Buf: —",
                "max_iters": "Max N: —",
                "armasm": "ARMASM: —",
                "ramfunc": "RAMFUNC: —",
                "tables_in_ram": "Tablice RAM: —",
                "proto_crc": "CRC-32: —",
            }
            for k, text in defaults.items():
                self._mcu_badges[k].configure(
                    text=text, fg_color=COLORS["neutral_bg"], text_color=COLORS["text_muted"]
                )
            return

        def _flag(val: int | None, label: str) -> tuple[str, tuple[str, str], tuple[str, str]]:
            if val is None:
                return f"{label}: ?", COLORS["neutral_bg"], COLORS["text_muted"]
            if val:
                return f"{label}: ON", COLORS["success_bg"], COLORS["success_text"]
            return f"{label}: OFF", COLORS["warning_bg"], COLORS["warning_text"]

        self._mcu_badges["mcu"].configure(
            text=f"MCU: {info.mcu}", fg_color=COLORS["neutral_bg"], text_color=COLORS["text"]
        )
        self._mcu_badges["sysclk"].configure(
            text=f"SYSCLK: {info.sysclk_hz / 1_000_000:.3f} MHz",
            fg_color=COLORS["success_bg"],
            text_color=COLORS["success_text"],
        )
        self._mcu_badges["dwt_ovh"].configure(
            text=f"DWT OVH: {info.dwt_ovh} cyc",
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
        )
        self._mcu_badges["buf_cap"].configure(
            text=f"Buf: {format_int(info.buf_cap)} B",
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
        )
        self._mcu_badges["max_iters"].configure(
            text=f"Max N: {info.max_iters}",
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
        )
        for key, label, val in (
            ("armasm", "ARMASM", info.armasm),
            ("ramfunc", "RAMFUNC", info.ramfunc),
            ("tables_in_ram", "Tablice RAM", info.tables_in_ram),
            ("proto_crc", "CRC-32", info.proto_crc),
        ):
            txt, bg, fg = _flag(val, label)
            self._mcu_badges[key].configure(text=txt, fg_color=bg, text_color=fg)

        self._update_iters_hint()

    # ------------------------------------------------------------------
    # Serial port management
    # ------------------------------------------------------------------
    def _refresh_ports(self) -> None:
        self._ports = list_serial_ports()
        self._port_map.clear()

        if not self._ports:
            self._port_menu.configure(values=["Brak portów"])
            self._port_var.set("Brak portów")
            self._append_log("app", "Nie wykryto dostępnych portów COM.")
            return

        labels: list[str] = []
        for p in self._ports:
            tag = " [ST-Link]" if p.is_stlink else ""
            lbl = f"{p.device} — {p.description}{tag}"
            if len(lbl) > 48:
                lbl = f"{p.device} — {p.description[:30]}…{tag}"
            labels.append(lbl)
            self._port_map[lbl] = p

        self._port_menu.configure(values=labels)
        st = find_stlink_port(self._ports)
        if st is not None:
            for lbl, info in self._port_map.items():
                if info.device == st.device:
                    self._port_var.set(lbl)
                    break
            self._append_log("ok", f"Wykryto ST-Link VCP: {st.device} ({st.description})")
        else:
            self._port_var.set(labels[0])

    def _toggle_connection(self) -> None:
        if self._client is not None and self._client.is_open:
            self._disconnect()
        else:
            self._connect()

    def _connect(self) -> None:
        selected = self._port_map.get(self._port_var.get())
        if selected is None:
            messagebox.showwarning("Brak portu", "Podłącz płytkę NUCLEO-U385RG-Q i kliknij „Odśwież”.")
            return
        try:
            baud = int(self._baud_var.get())
        except ValueError:
            messagebox.showerror("Błąd konfiguracji", "Nieprawidłowa prędkość transmisji (baud).")
            return

        client = Stm32Client(selected.device, baud=baud)
        try:
            client.open()
        except (serial.SerialException, OSError, ValueError) as exc:
            messagebox.showerror("Błąd połączenia", f"Nie udało się otworzyć {selected.device}:\n{exc}")
            self._append_log("err", f"Błąd otwarcia portu {selected.device}: {exc}")
            return

        self._client = client
        self._mcu_info = None
        self._update_mcu_strip()
        self._demo_tab.on_connection_changed(True)
        self._update_controls_state()
        self._append_log("ok", f"Otwarto port {selected.device} ({baud} bps, 8N1).")
        self._set_status(f"Połączono z {selected.device} — wykonywanie PING...")
        self._start_ping()

    def _disconnect(self) -> None:
        self._demo_tab.stop_auto()
        if self._client is not None:
            port = self._client.port
            try:
                self._client.close()
            except Exception as exc:
                self._append_log("warn", f"Błąd podczas zamykania portu: {exc}")
            self._client = None
            self._append_log("app", f"Zamknięto port {port}.")
        self._mcu_info = None
        self._update_mcu_strip()
        self._demo_tab.on_connection_changed(False)
        self._update_controls_state()
        self._set_status("Rozłączono.")

    # ------------------------------------------------------------------
    # Background task launcher & event queue
    # ------------------------------------------------------------------
    def _launch_worker(self, task_name: str, fn: Callable[[], None]) -> None:
        if self._is_running:
            return
        self._cancel_event = threading.Event()
        self._is_running = True
        self._run_started_at = time.monotonic()
        self._update_controls_state()
        self._set_status(task_name)

        def runner() -> None:
            try:
                fn()
            except CancelledError as exc:
                self._events.put(("cancelled", str(exc)))
            except (ProtocolError, TimeoutError, RuntimeError, ValueError, serial.SerialException) as exc:
                self._events.put(("error", str(exc)))
            except Exception as exc:
                self._events.put(("error", f"Nieoczekiwany błąd: {exc}"))
            finally:
                self._events.put(("done", task_name))

        self._worker_thread = threading.Thread(target=runner, daemon=True)
        self._worker_thread.start()

    def _request_cancel(self) -> None:
        if self._is_running and not self._cancel_event.is_set():
            self._cancel_event.set()
            self._set_status("Anulowanie po zakończeniu bieżącej komendy MCU...")
            self._append_log("warn", "Żądanie anulowania — oczekiwanie na zakończenie bieżącej operacji.")

    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self._events.get_nowait()
                self._handle_event(kind, payload)
        except queue.Empty:
            pass

        if self._is_running and self._run_started_at is not None:
            elapsed = time.monotonic() - self._run_started_at
            self._elapsed_label.configure(text=f"Czas: {elapsed:.1f} s")

        if not self._closing:
            self._poll_job = self.after(50, self._poll_events)

    def _handle_event(self, kind: str, payload: Any) -> None:
        if kind == "log":
            level, text = payload
            self._append_log(level, text)
        elif kind == "test_log":
            self._append_test_line(payload)
            self._append_log("mcu", payload)
        elif kind == "ping_ok":
            self._mcu_info = McuInfo.from_ping(payload)
            self._update_mcu_strip()
            self._append_log(
                "ok",
                f"PING OK: {self._mcu_info.mcu}, SYSCLK={self._mcu_info.sysclk_hz} Hz, "
                f"DWT_OVH={self._mcu_info.dwt_ovh}, ARMASM={self._mcu_info.armasm}, "
                f"RAMFUNC={self._mcu_info.ramfunc}, TABLES_RAM={self._mcu_info.tables_in_ram}",
            )
            self._set_status(
                f"Połączono: {self._mcu_info.mcu} @ {self._mcu_info.sysclk_hz / 1_000_000:.3f} MHz"
            )
        elif kind == "test_done":
            res = payload
            passed = res.get("status") == "pass"
            scope = str(res.get("scope", "all")).upper()
            elapsed = (time.monotonic() - self._run_started_at) if self._run_started_at else 0.0
            if passed:
                self._test_result_badge.configure(
                    text=f"PASS ({scope}, {elapsed:.1f} s)",
                    fg_color=COLORS["success_bg"],
                    text_color=COLORS["success_text"],
                )
                self._append_test_line(f"=== WYNIK {scope}: PASS ({elapsed:.2f} s) ===")
                self._append_log("ok", f"TEST {scope}: PASS ({elapsed:.2f} s)")
                self._set_status(f"Testy {scope} zakończone: PASS")
            else:
                self._test_result_badge.configure(
                    text=f"FAIL ({scope}, {elapsed:.1f} s)",
                    fg_color=COLORS["danger_bg"],
                    text_color=COLORS["danger_text"],
                )
                self._append_test_line(f"=== WYNIK {scope}: FAIL — {res} ===")
                self._append_log("err", f"TEST {scope}: FAIL — {res}")
                self._set_status(f"Testy {scope} zakończone: FAIL")
        elif kind == "progress":
            step, total, pt = payload
            self._upsert_point(pt)
            frac = step / total if total > 0 else 1.0
            self._progress_bar.set(frac)
            self._progress_pct.configure(text=f"{round(frac * 100)}%")
            self._progress_label.configure(
                text=(
                    f"Krok {step}/{total}: {pt.algo} {pt.mode} {pt.direction} "
                    f"{pt.size} B → {pt.metrics.throughput_kbs:.1f} KiB/s"
                )
            )
            self._refresh_table()
            self._update_kpis()
            self._chart_panel.set_points(
                self._points,
                redraw=(self._tabs.get() == "Wykresy"),
            )
            self._append_log(
                "ok",
                f"[{step}/{total}] {pt.algo} {pt.mode} {pt.direction} {pt.size} B: "
                f"avg={pt.response['avg_cyc']} cyc (std={unscale_std_cyc(pt.response):.2f}), "
                f"{pt.metrics.cpb:.2f} cyc/B, {pt.metrics.throughput_kbs:.1f} KiB/s",
            )
        elif kind == "bench_status":
            self._progress_label.configure(text=payload)
            self._set_status(payload)
        elif kind == "demo_ok":
            pkt = payload
            self._demo_tab.handle_wire_packet(pkt)
            self._append_log(
                "ok",
                f"DEMO SEQ={pkt.seq} ({pkt.source}, {pkt.temp_c:.1f} °C, "
                f"enc={int(pkt.encrypted)}, {pkt.algo} {pkt.mode}, fault={pkt.fault})",
            )
            self._set_status(f"Odebrano pakiet Vsense SEQ={pkt.seq} ({pkt.temp_c:.1f} °C).")
        elif kind == "cancelled":
            self._progress_label.configure(text=f"Anulowano: {payload}")
            self._append_log("warn", str(payload))
            self._set_status(str(payload))
            if self._tabs.get() == "Testy MCU":
                self._test_result_badge.configure(
                    text="Anulowano",
                    fg_color=COLORS["warning_bg"],
                    text_color=COLORS["warning_text"],
                )
        elif kind == "error":
            self._append_log("err", str(payload))
            self._set_status(f"Błąd: {payload}")
            messagebox.showerror("Błąd komunikacji / pomiaru", str(payload))
        elif kind == "done":
            self._is_running = False
            if self._run_started_at is not None:
                elapsed = time.monotonic() - self._run_started_at
                self._elapsed_label.configure(text=f"Ostatnia akcja: {elapsed:.1f} s")
            self._run_started_at = None
            self._update_controls_state()
            self._chart_panel.set_points(
                self._points,
                redraw=(self._tabs.get() == "Wykresy"),
            )

    # ------------------------------------------------------------------
    # Commands: PING, TEST, BENCH
    # ------------------------------------------------------------------
    def _ensure_connected(self) -> Stm32Client | None:
        if self._client is None or not self._client.is_open:
            messagebox.showwarning("Brak połączenia", "Najpierw połącz się z płytką STM32.")
            return None
        return self._client

    def _start_ping(self) -> None:
        client = self._ensure_connected()
        if client is None:
            return

        def task() -> None:
            self._events.put(("log", ("cmd", "→ PING")))
            res = client.ping(
                timeout_s=2.5,
                on_log=lambda line: self._events.put(("log", ("mcu", line))),
            )
            if res.get("status") != "ok":
                raise ProtocolError(f"Nieprawidłowa odpowiedź PING: {res}")
            self._events.put(("ping_ok", res))

        self._launch_worker("Wysyłanie PING...", task)

    def _start_tests(self) -> None:
        client = self._ensure_connected()
        if client is None:
            return
        scope = self._test_scope_var.get()
        self._test_result_badge.configure(
            text=f"W trakcie ({scope})...",
            fg_color=COLORS["warning_bg"],
            text_color=COLORS["warning_text"],
        )
        self._append_test_line(f"--- Start TEST {scope} ({datetime.now().strftime('%H:%M:%S')}) ---")

        def task() -> None:
            self._events.put(("log", ("cmd", f"→ TEST {scope}")))
            res = client.run_tests(
                scope=scope,
                timeout_s=45.0,
                on_log=lambda line: self._events.put(("test_log", line)),
                cancel_event=self._cancel_event,
            )
            self._events.put(("test_done", res))

        self._launch_worker(f"Wykonywanie TEST {scope}...", task)

    def _start_demo_packet(
        self,
        encrypted: bool,
        algo: str,
        mode: str,
        fault: str,
        key_hex: str,
    ) -> None:
        client = self._ensure_connected()
        if client is None:
            return

        def task() -> None:
            kind = "ENC" if encrypted else "PLAIN"
            self._events.put(("log", ("cmd", f"→ DEMO {kind} {algo} {mode} {fault}")))
            res = client.run_demo(
                encrypted=encrypted,
                algo=algo,
                mode=mode,
                fault=fault,
                key_hex=key_hex or None,
                timeout_s=5.0,
                on_log=lambda line: self._events.put(("log", ("mcu", line))),
                cancel_event=self._cancel_event,
            )
            pkt = packet_from_mcu_response(res)
            self._events.put(("demo_ok", pkt))

        self._launch_worker("Odczyt Vsense z STM32...", task)

    def _validate_bench_inputs(
        self,
    ) -> tuple[str, list[tuple[str, str]], list[str], list[int], int, int] | None:
        run_mode = self._run_mode_var.get()
        max_n = self._mcu_info.max_iters if self._mcu_info is not None else MAX_ITERS
        max_sz = min(MAX_SIZE, self._mcu_info.buf_cap) if self._mcu_info is not None else MAX_SIZE

        try:
            iters = int(self._iters_var.get().strip())
        except ValueError:
            messagebox.showerror("Nieprawidłowe dane", "Liczba iteracji N musi być liczbą całkowitą.")
            return None
        if not 1 <= iters <= max_n:
            messagebox.showerror("Nieprawidłowe dane", f"Liczba iteracji N musi mieścić się w zakresie 1..{max_n}.")
            return None

        try:
            warmup = int(self._warmup_var.get().strip())
        except ValueError:
            messagebox.showerror("Nieprawidłowe dane", "Wartość Warmup musi być liczbą całkowitą.")
            return None
        if not 0 <= warmup <= 64:
            messagebox.showerror("Nieprawidłowe dane", "Wartość Warmup musi mieścić się w zakresie 0..64.")
            return None

        dir_choice = self._dir_var.get()
        directions = ["ENC", "DEC"] if dir_choice == "ENC + DEC" else [dir_choice]

        if run_mode == RUN_SINGLE:
            algo = self._algo_var.get()
            mode = self._hw_mode_var.get()
            allowed = SUPPORTED_ALGOS.get(algo, ("SW",))
            if mode not in allowed:
                mode = allowed[0]
            try:
                sz = int(self._single_size_var.get().strip())
            except ValueError:
                messagebox.showerror("Nieprawidłowe dane", "Rozmiar danych musi być liczbą całkowitą.")
                return None
            if not MIN_SIZE <= sz <= max_sz:
                messagebox.showerror("Nieprawidłowe dane", f"Rozmiar musi mieścić się w zakresie {MIN_SIZE}..{max_sz} B.")
                return None
            return run_mode, [(algo, mode)], directions, [sz], iters, warmup

        try:
            sizes = parse_size_list(self._sizes_list_var.get(), min_size=MIN_SIZE, max_size=max_sz)
        except ValueError as exc:
            messagebox.showerror("Nieprawidłowe rozmiary", str(exc))
            return None

        if run_mode == RUN_SWEEP:
            algo = self._algo_var.get()
            targets = [(algo, m) for m in SUPPORTED_ALGOS.get(algo, ("SW",))]
        else:
            targets = [(algo, m) for algo, modes in SUPPORTED_ALGOS.items() for m in modes]

        return run_mode, targets, directions, sizes, iters, warmup

    def _start_benchmark(self) -> None:
        client = self._ensure_connected()
        if client is None:
            return
        parsed = self._validate_bench_inputs()
        if parsed is None:
            return

        run_mode, targets, directions, sizes, iters, warmup = parsed
        if not self._keep_prev_var.get():
            self._clear_results(confirm=False)

        total = len(directions) * len(sizes) * len(targets)
        self._progress_bar.set(0.0)
        self._progress_pct.configure(text="0%")
        self._progress_label.configure(text=f"Przygotowanie ({total} punktów)...")

        cached_info = self._mcu_info

        def task() -> None:
            info = cached_info
            if info is None:
                self._events.put(("log", ("cmd", "→ PING (pobranie metadanych)")))
                ping_res = client.ping(
                    timeout_s=2.5,
                    on_log=lambda line: self._events.put(("log", ("mcu", line))),
                )
                if ping_res.get("status") != "ok":
                    raise ProtocolError(f"Nieprawidłowa odpowiedź PING: {ping_res}")
                info = McuInfo.from_ping(ping_res)
                self._events.put(("ping_ok", ping_res))

            completed = 0
            if run_mode == RUN_SINGLE:
                algo, mode = targets[0]
                direction = directions[0]
                sz = sizes[0]
                cmd_desc = f"BENCH {algo} {mode} {direction} {sz} {iters} {warmup}"
                self._events.put(("bench_status", f"Wykonywanie: {cmd_desc}"))
                self._events.put(("log", ("cmd", f"→ {cmd_desc}")))
                res = client.run_bench(
                    algo=algo,
                    mode=mode,
                    direction=direction,
                    size=sz,
                    iters=iters,
                    warmup=warmup,
                    on_log=lambda line: self._events.put(("log", ("mcu", line))),
                    cancel_event=self._cancel_event,
                )
                if res.get("status") != "ok":
                    raise ProtocolError(f"Błąd {algo} {mode} dla size={sz}: {res}")
                metrics = calc_metrics(res, sysclk_hz=info.sysclk_hz)
                row = build_sweep_row(algo, mode, direction, res, metrics, mcu_info=info)
                pt = SweepPoint(
                    algo=algo,
                    mode=mode,
                    direction=direction,
                    size=sz,
                    response=res,
                    metrics=metrics,
                    row=row,
                )
                self._events.put(("progress", (1, 1, pt)))
                self._events.put(("bench_status", f"Zakończono pojedynczy pomiar ({algo} {mode} {direction} {sz} B)."))
                return

            for direction in directions:
                def on_point(_step: int, _sub_total: int, pt: SweepPoint) -> None:
                    nonlocal completed
                    completed += 1
                    self._events.put(("progress", (completed, total, pt)))

                self._events.put(
                    ("log", ("cmd", f"→ Seria {direction}: {len(targets)} celów × {len(sizes)} rozmiarów, N={iters}, warmup={warmup}"))
                )
                run_matrix(
                    client=client,
                    targets=targets,
                    direction=direction,
                    iters=iters,
                    sizes=sizes,
                    sysclk_hz=info.sysclk_hz,
                    warmup=warmup,
                    mcu_info=info,
                    on_point=on_point,
                    on_log=lambda line: self._events.put(("log", ("mcu", line))),
                    cancel_event=self._cancel_event,
                )

            self._events.put(("bench_status", f"Zakończono serię ({total} punktów). Możesz wyeksportować CSV."))

        self._launch_worker(f"Benchmark ({run_mode})...", task)

    # ------------------------------------------------------------------
    # Results storage, sorting, KPI cards, CSV import/export
    # ------------------------------------------------------------------
    def _upsert_point(self, pt: SweepPoint) -> None:
        key = (pt.algo, pt.mode, pt.direction, pt.size)
        if key in self._point_index:
            self._points[self._point_index[key]] = pt
        else:
            self._point_index[key] = len(self._points)
            self._points.append(pt)

    def _clear_results(self, confirm: bool = False) -> None:
        if confirm and self._points:
            if not messagebox.askyesno("Wyczyść wyniki", "Usunąć wszystkie zebrane wyniki z tabeli i wykresów?"):
                return
        self._points.clear()
        self._point_index.clear()
        self._progress_bar.set(0.0)
        self._progress_pct.configure(text="0%")
        self._progress_label.configure(text="Gotowy do pomiaru")
        self._refresh_table()
        self._update_kpis()
        self._chart_panel.set_points([], redraw=True)
        self._update_controls_state()

    def _sort_table_by(self, col_id: str) -> None:
        if self._sort_col == col_id:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_col = col_id
            self._sort_reverse = False
        self._refresh_table()

    def _point_sort_value(self, pt: SweepPoint, speedups: dict[tuple[str, str, int], float], col: str) -> Any:
        r = pt.response
        if col == "algo":
            return pt.algo
        if col == "mode":
            return pt.mode
        if col == "dir":
            return pt.direction
        if col == "size":
            return pt.size
        if col == "iters":
            return int(r.get("iters", 0))
        if col == "std_cyc":
            return unscale_std_cyc(r)
        if col == "cpb":
            return pt.metrics.cpb
        if col == "kbs":
            return pt.metrics.throughput_kbs
        if col == "speedup":
            if pt.mode == "HW":
                return speedups.get((pt.algo, pt.direction, pt.size), -1.0)
            return -1.0
        return int(r.get(col, 0))

    def _refresh_table(self) -> None:
        speedups = compute_speedup_map(self._points)
        rows = list(self._points)
        if self._sort_col is not None:
            rows.sort(
                key=lambda pt: self._point_sort_value(pt, speedups, self._sort_col),
                reverse=self._sort_reverse,
            )

        for col_id, heading, _w, _a, _n in TABLE_COLUMNS:
            arrow = ""
            if self._sort_col == col_id:
                arrow = " ↓" if self._sort_reverse else " ↑"
            self._tree.heading(col_id, text=heading + arrow)

        existing = self._tree.get_children()
        if existing:
            self._tree.delete(*existing)

        for idx, pt in enumerate(rows):
            r = pt.response
            sp = speedups.get((pt.algo, pt.direction, pt.size)) if pt.mode == "HW" else None
            values = (
                ALGO_SHORT_LABEL.get(pt.algo, pt.algo),
                pt.mode,
                pt.direction,
                format_int(pt.size),
                format_int(r.get("iters", 0)),
                format_int(r.get("min_cyc", 0)),
                format_int(r.get("med_cyc", r.get("avg_cyc", 0))),
                format_int(r.get("avg_cyc", 0)),
                format_int(r.get("max_cyc", 0)),
                f"{unscale_std_cyc(r):.2f}",
                format_int(r.get("avg_us", 0)),
                f"{pt.metrics.cpb:.2f}",
                f"{pt.metrics.throughput_kbs:.1f}",
                format_speedup(sp),
                format_int(r.get("ovh_cyc", 0)),
            )
            tag = "even" if idx % 2 == 0 else "odd"
            self._tree.insert("", "end", values=values, tags=(tag,))

        self._table_info_label.configure(
            text=f"Wiersze: {len(self._points)}  •  Kliknij nagłówek kolumny, aby posortować."
        )

    def _update_kpis(self) -> None:
        self._kpi_points.configure(text=str(len(self._points)))
        if not self._points:
            self._kpi_peak_kbs.configure(text="—")
            self._kpi_best_speedup.configure(text="—")
            self._kpi_last_cpb.configure(text="—")
            return

        nonzero = [pt for pt in self._points if pt.size > 0]
        if nonzero:
            best_kbs = max(nonzero, key=lambda p: p.metrics.throughput_kbs)
            self._kpi_peak_kbs.configure(text=f"{best_kbs.metrics.throughput_kbs:.1f} KiB/s")
        else:
            self._kpi_peak_kbs.configure(text="—")

        speedups = compute_speedup_map(self._points)
        if speedups:
            self._kpi_best_speedup.configure(text=format_speedup(max(speedups.values())))
        else:
            self._kpi_best_speedup.configure(text="—")

        last = self._points[-1]
        self._kpi_last_cpb.configure(text=f"{last.metrics.cpb:.2f}" if last.size > 0 else "0 B")

    def _suggested_csv_name(self) -> str:
        stamp = datetime.now().strftime("%Y%m%d_%H%M")
        dirs = sorted({p.direction.lower() for p in self._points})
        dir_part = "_".join(dirs) if dirs else "bench"
        algos = sorted({p.algo.lower() for p in self._points})
        algo_part = algos[0] if len(algos) == 1 else "compare"
        iters_set = {int(p.response.get("iters", 0)) for p in self._points}
        n_part = f"n{next(iter(iters_set))}" if len(iters_set) == 1 else "nmix"
        return f"bench_{algo_part}_{dir_part}_{n_part}_{stamp}.csv"

    def _export_csv(self) -> None:
        if not self._points:
            messagebox.showinfo("Eksport CSV", "Brak danych do zapisania.")
            return
        path = filedialog.asksaveasfilename(
            title="Zapisz wyniki benchmarku do CSV",
            defaultextension=".csv",
            initialfile=self._suggested_csv_name(),
            filetypes=[("Pliki CSV", "*.csv"), ("Wszystkie pliki", "*.*")],
        )
        if not path:
            return
        try:
            out_path = save_csv(path, [pt.row for pt in self._points])
            self._append_log("ok", f"Wyeksportowano {len(self._points)} wierszy do: {out_path}")
            self._set_status(f"Zapisano CSV: {out_path.name}")
            messagebox.showinfo("Eksport CSV", f"Zapisano {len(self._points)} wierszy:\n{out_path}")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Błąd zapisu CSV", str(exc))

    def _import_csv(self) -> None:
        if self._is_running:
            return
        path = filedialog.askopenfilename(
            title="Wczytaj wyniki benchmarku z CSV",
            filetypes=[("Pliki CSV", "*.csv"), ("Wszystkie pliki", "*.*")],
        )
        if not path:
            return
        try:
            raw_rows = load_csv(path)
            if not raw_rows:
                raise ValueError("Plik CSV nie zawiera żadnych wierszy danych.")
            loaded = [sweep_point_from_csv_row(r) for r in raw_rows]
        except (OSError, KeyError, ValueError) as exc:
            messagebox.showerror("Błąd wczytywania CSV", f"Nie udało się wczytać pliku:\n{exc}")
            self._append_log("err", f"Błąd importu CSV ({path}): {exc}")
            return

        if not self._keep_prev_var.get():
            self._points.clear()
            self._point_index.clear()
        for pt in loaded:
            self._upsert_point(pt)

        # Populate MCU strip from CSV metadata when no board is connected.
        if self._client is None:
            first_row = raw_rows[0]
            if any(first_row.get(k) for k in ("mcu", "sysclk_hz", "armasm", "ramfunc", "tables_in_ram")):
                def _opt_int(k: str) -> int | None:
                    v = first_row.get(k)
                    return int(float(v)) if v not in (None, "") else None

                self._mcu_info = McuInfo(
                    mcu=str(first_row.get("mcu") or "STM32U385"),
                    sysclk_hz=int(float(first_row.get("sysclk_hz") or DEFAULT_SYSCLK_HZ)),
                    ramfunc=_opt_int("ramfunc"),
                    tables_in_ram=_opt_int("tables_in_ram"),
                    armasm=_opt_int("armasm"),
                )
                self._update_mcu_strip()

        self._refresh_table()
        self._update_kpis()
        self._chart_panel.set_points(self._points, redraw=True)
        self._update_controls_state()
        self._append_log("ok", f"Wczytano {len(loaded)} wierszy z: {path}")
        self._set_status(f"Wczytano {len(loaded)} wierszy z pliku CSV.")

    # ------------------------------------------------------------------
    # Logging & test console helpers
    # ------------------------------------------------------------------
    def _set_status(self, text: str) -> None:
        self._status_label.configure(text=text)

    def _matches_log_filter(self, level: str) -> bool:
        flt = self._log_filter_var.get()
        if flt == "Wszystkie":
            return True
        if flt == "MCU":
            return level == "mcu"
        if flt == "APP":
            return level in ("app", "cmd", "ok")
        if flt == "BŁĘDY":
            return level in ("warn", "err")
        return True

    def _append_log(self, level: str, text: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self._log_entries.append((ts, level, text))
        if not self._matches_log_filter(level):
            return
        self._log_textbox.configure(state="normal")
        self._log_textbox.insert("end", f"[{ts}] {text}\n", level)
        if self._autoscroll_var.get():
            self._log_textbox.see("end")
        self._log_textbox.configure(state="disabled")

    def _rebuild_log_view(self) -> None:
        self._log_textbox.configure(state="normal")
        self._log_textbox.delete("1.0", "end")
        for ts, level, text in self._log_entries:
            if self._matches_log_filter(level):
                self._log_textbox.insert("end", f"[{ts}] {text}\n", level)
        if self._autoscroll_var.get():
            self._log_textbox.see("end")
        self._log_textbox.configure(state="disabled")

    def _clear_logs(self) -> None:
        self._log_entries.clear()
        self._log_textbox.configure(state="normal")
        self._log_textbox.delete("1.0", "end")
        self._log_textbox.configure(state="disabled")

    def _copy_logs(self) -> None:
        content = self._log_textbox.get("1.0", "end-1c")
        self.clipboard_clear()
        self.clipboard_append(content)
        self._set_status("Skopiowano logi do schowka.")

    def _save_logs(self) -> None:
        content = self._log_textbox.get("1.0", "end-1c")
        if not content:
            messagebox.showinfo("Zapis logu", "Log jest pusty.")
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            title="Zapisz logi komunikacji",
            defaultextension=".txt",
            initialfile=f"stm32_log_{stamp}.txt",
            filetypes=[("Plik tekstowy", "*.txt"), ("Wszystkie pliki", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content + "\n")
            self._set_status(f"Zapisano log: {path}")
        except OSError as exc:
            messagebox.showerror("Błąd zapisu logu", str(exc))

    def _append_test_line(self, line: str) -> None:
        upper = line.upper()
        if "[FAIL]" in upper or ": FAIL" in upper:
            tag = "err"
        elif "[PASS]" in upper or ": PASS" in upper:
            tag = "ok"
        elif re.search(r"\b(FAIL|FAILED|ERROR|BŁĄD)\b", upper):
            tag = "err"
        elif line.startswith("---") or line.startswith("==="):
            tag = "cmd"
        else:
            tag = "mcu"
        self._test_textbox.configure(state="normal")
        self._test_textbox.insert("end", f"{line}\n", tag)
        self._test_textbox.see("end")
        self._test_textbox.configure(state="disabled")

    def _clear_test_output(self) -> None:
        self._test_textbox.configure(state="normal")
        self._test_textbox.delete("1.0", "end")
        self._test_textbox.configure(state="disabled")
        self._test_result_badge.configure(
            text="Oczekiwanie",
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text_muted"],
        )

    # ------------------------------------------------------------------
    # Clean shutdown
    # ------------------------------------------------------------------
    def _on_close(self) -> None:
        self._closing = True
        self._demo_tab.stop_auto()
        if self._poll_job is not None:
            try:
                self.after_cancel(self._poll_job)
            except Exception:
                pass
            self._poll_job = None

        if self._is_running:
            self._cancel_event.set()
            if self._worker_thread is not None:
                self._worker_thread.join(timeout=0.6)

        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

        self.destroy()


def main() -> int:
    """Launch the STM32 crypto benchmark GUI."""
    app = CryptoBenchmarkApp()
    app.mainloop()
    return 0
