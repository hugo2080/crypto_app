"""Hybrid Alice (STM32 Vsense / Offline) -> UART -> Bob/Eve presentation tab."""

from collections.abc import Callable
from tkinter import messagebox

import customtkinter as ctk
import matplotlib

matplotlib.use("TkAgg")
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from crypto_core import (
    DEMO_KEY_SIZES,
    FAULT_FAIL_OPEN,
    FAULT_NONE,
    FAULT_REUSE_IV,
    FAULT_ZERO_KEY,
    SUPPORTED_ALGOS,
    WirePacket,
    bob_receive,
    build_offline_packet,
    compute_bit_stats,
    eve_intercept,
    format_hex_grouped,
    generate_demo_key,
    tamper_packet,
)
from gui_app.theme import COLORS, FONT_FAMILY, MATPLOTLIB_PALETTES, MONO_FAMILY, format_int

SRC_STM32 = "STM32 (UART)"
SRC_OFFLINE = "Offline (PC)"

MODE_ENC = "Szyfrowana"
MODE_PLAIN = "Nieszyfrowana"

FAULT_LABELS: list[tuple[str, str]] = [
    ("Poprawny", FAULT_NONE),
    ("Fail-open", FAULT_FAIL_OPEN),
    ("Klucz 0x00", FAULT_ZERO_KEY),
    ("Reuse IV", FAULT_REUSE_IV),
]
FAULT_LABEL_TO_CODE = dict(FAULT_LABELS)
FAULT_CODE_TO_LABEL = {code: lbl for lbl, code in FAULT_LABELS}

HIST_BITS = "Bity 0 vs 1"
HIST_BYTES = "Bajty (16)"
HIST_XOR = "C1 ⊕ C2"


class CommunicationDemoTab(ctk.CTkFrame):
    """Interactive Alice -> Channel -> Bob/Eve view with bit-distribution histogram."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        get_appearance_mode: Callable[[], str],
        is_connected: Callable[[], bool],
        is_busy: Callable[[], bool],
        get_sysclk_hz: Callable[[], int],
        request_stm32_packet: Callable[[bool, str, str, str, str], None],
        on_log: Callable[[str, str], None],
        **kwargs,
    ) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self._get_appearance = get_appearance_mode
        self._is_connected = is_connected
        self._is_busy = is_busy
        self._get_sysclk_hz = get_sysclk_hz
        self._request_stm32 = request_stm32_packet
        self._on_log = on_log

        self._keys: dict[str, bytes] = {algo: generate_demo_key(algo) for algo in DEMO_KEY_SIZES}
        self._offline_seq = 0
        self._last_temp_c: float | None = None
        self._orig_packet: WirePacket | None = None
        self._wire_packet: WirePacket | None = None
        self._prev_same_iv_packet: WirePacket | None = None
        self._tamper_notes: list[str] = []
        self._last_xor_bytes: bytes | None = None
        self._auto_job: str | None = None

        self.grid_rowconfigure(1, weight=0)
        self.grid_rowconfigure(2, weight=1)
        self.grid_columnconfigure(0, weight=1)

        self._build_controls()
        self._build_top_flow()
        self._build_bottom_row()
        self._on_algo_change()
        self._on_enc_mode_change()
        self.update_controls_state()
        self._render_histogram()

    # ------------------------------------------------------------------
    # Top control bar
    # ------------------------------------------------------------------
    def _build_controls(self) -> None:
        card = ctk.CTkFrame(self, fg_color=COLORS["surface"], corner_radius=10)
        card.grid(row=0, column=0, sticky="ew", pady=(4, 6))

        row1 = ctk.CTkFrame(card, fg_color="transparent")
        row1.pack(fill="x", padx=12, pady=(8, 4))

        ctk.CTkLabel(row1, text="Źródło:", font=(FONT_FAMILY, 12), text_color=COLORS["text_muted"]).pack(
            side="left", padx=(0, 6)
        )
        self._source_var = ctk.StringVar(value=SRC_OFFLINE)
        self._source_seg = ctk.CTkSegmentedButton(
            row1,
            values=[SRC_STM32, SRC_OFFLINE],
            variable=self._source_var,
            command=lambda _v: self.update_controls_state(),
            font=(FONT_FAMILY, 11),
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._source_seg.pack(side="left", padx=(0, 12))

        ctk.CTkLabel(row1, text="Transmisja:", font=(FONT_FAMILY, 12), text_color=COLORS["text_muted"]).pack(
            side="left", padx=(0, 6)
        )
        self._enc_mode_var = ctk.StringVar(value=MODE_ENC)
        self._enc_mode_seg = ctk.CTkSegmentedButton(
            row1,
            values=[MODE_ENC, MODE_PLAIN],
            variable=self._enc_mode_var,
            command=lambda _v: self._on_enc_mode_change(),
            font=(FONT_FAMILY, 11),
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._enc_mode_seg.pack(side="left", padx=(0, 12))

        self._algo_var = ctk.StringVar(value="AES128_GCM")
        self._algo_menu = ctk.CTkOptionMenu(
            row1,
            variable=self._algo_var,
            values=list(SUPPORTED_ALGOS.keys()),
            command=lambda _v: self._on_algo_change(),
            width=164,
            fg_color=COLORS["accent"],
            button_color=COLORS["accent_btn"],
            button_hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
            font=(FONT_FAMILY, 11),
        )
        self._algo_menu.pack(side="left", padx=(0, 8))

        self._hw_mode_var = ctk.StringVar(value="HW")
        self._hw_mode_seg = ctk.CTkSegmentedButton(
            row1,
            values=["SW", "HW"],
            variable=self._hw_mode_var,
            width=84,
            font=(FONT_FAMILY, 11),
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._hw_mode_seg.pack(side="left", padx=(0, 12))

        self._send_btn = ctk.CTkButton(
            row1,
            text="Wyślij pakiet",
            width=116,
            command=self.send_packet,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
            font=(FONT_FAMILY, 12, "bold"),
        )
        self._send_btn.pack(side="right")

        self._auto_var = ctk.BooleanVar(value=False)
        self._auto_switch = ctk.CTkSwitch(
            row1,
            text="Auto 1 s",
            variable=self._auto_var,
            command=self._on_auto_toggle,
            font=(FONT_FAMILY, 12),
        )
        self._auto_switch.pack(side="right", padx=(0, 12))

        row2 = ctk.CTkFrame(card, fg_color="transparent")
        row2.pack(fill="x", padx=12, pady=(2, 8))

        ctk.CTkLabel(
            row2,
            text="Scenariusz inicjalizacji:",
            font=(FONT_FAMILY, 12, "bold"),
            text_color=COLORS["text_muted"],
        ).pack(side="left", padx=(0, 8))

        self._fault_var = ctk.StringVar(value="Poprawny")
        self._fault_seg = ctk.CTkSegmentedButton(
            row2,
            values=[lbl for lbl, _c in FAULT_LABELS],
            variable=self._fault_var,
            command=lambda _v: self._update_fault_hint(),
            font=(FONT_FAMILY, 11),
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._fault_seg.pack(side="left", padx=(0, 12))

        self._fault_hint = ctk.CTkLabel(
            row2,
            text="",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
        )
        self._fault_hint.pack(side="left", padx=(0, 12))

        self._new_key_btn = ctk.CTkButton(
            row2,
            text="Nowy klucz K",
            width=106,
            command=self._rotate_key,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            text_color_disabled=COLORS["neutral_disabled_text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 11, "bold"),
        )
        self._new_key_btn.pack(side="right")

        self._reset_hist_btn = ctk.CTkButton(
            row2,
            text="Wyczyść demo",
            width=104,
            command=self._reset_demo,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 11),
        )
        self._reset_hist_btn.pack(side="right", padx=(0, 8))

        self._update_fault_hint()

    # ------------------------------------------------------------------
    # Top flow row: Alice -> Tor -> Bob
    # ------------------------------------------------------------------
    def _build_top_flow(self) -> None:
        flow = ctk.CTkFrame(self, fg_color="transparent")
        flow.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        flow.grid_columnconfigure(0, weight=1, uniform="flow")
        flow.grid_columnconfigure(1, weight=2, uniform="flow")
        flow.grid_columnconfigure(2, weight=1, uniform="flow")

        # Alice card
        alice = ctk.CTkFrame(flow, fg_color=COLORS["surface"], corner_radius=10)
        alice.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self._card_header(alice, "Alice — Nadawca (Vsense)", "STM32U385 / offline")

        self._alice_temp = ctk.CTkLabel(
            alice,
            text="— °C",
            font=(FONT_FAMILY, 26, "bold"),
            text_color=COLORS["text"],
        )
        self._alice_temp.pack(anchor="w", padx=12, pady=(4, 2))

        self._alice_meta = ctk.CTkLabel(
            alice,
            text="VDDA: —  •  RAW: —  •  SEQ: —\nCzas szyfrowania: —",
            font=(MONO_FAMILY, 11),
            text_color=COLORS["text_muted"],
            justify="left",
        )
        self._alice_meta.pack(anchor="w", padx=12, pady=(0, 6))

        ctk.CTkLabel(
            alice,
            text="Klucz sesyjny K (współdzielony z Bobem):",
            font=(FONT_FAMILY, 10),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=12)
        self._alice_key_lbl = ctk.CTkLabel(
            alice,
            text="—",
            font=(MONO_FAMILY, 10),
            fg_color=COLORS["surface_alt"],
            text_color=COLORS["text"],
            corner_radius=6,
            padx=8,
            pady=5,
            wraplength=280,
            justify="left",
        )
        self._alice_key_lbl.pack(fill="x", padx=12, pady=(2, 10))

        # Channel / Wire card
        wire = ctk.CTkFrame(flow, fg_color=COLORS["surface"], corner_radius=10)
        wire.grid(row=0, column=1, sticky="nsew", padx=3)
        hdr_row = ctk.CTkFrame(wire, fg_color="transparent")
        hdr_row.pack(fill="x", padx=12, pady=(10, 4))
        ctk.CTkLabel(
            hdr_row,
            text="Tor transmisyjny (UART)",
            font=(FONT_FAMILY, 13, "bold"),
            text_color=COLORS["text"],
        ).pack(side="left")
        self._wire_badge = ctk.CTkLabel(
            hdr_row,
            text="Oczekiwanie",
            font=(FONT_FAMILY, 11, "bold"),
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text_muted"],
            corner_radius=6,
            padx=8,
            pady=2,
        )
        self._wire_badge.pack(side="right")

        self._wire_box = ctk.CTkTextbox(
            wire,
            height=118,
            font=(MONO_FAMILY, 10),
            fg_color=COLORS["surface_alt"],
            text_color=COLORS["text"],
            wrap="char",
        )
        self._wire_box.pack(fill="x", padx=12, pady=(0, 6))
        self._wire_box.configure(state="disabled")

        mitm_bar = ctk.CTkFrame(wire, fg_color="transparent")
        mitm_bar.pack(fill="x", padx=12, pady=(0, 10))
        ctk.CTkLabel(
            mitm_bar, text="Ingerencja:", font=(FONT_FAMILY, 11), text_color=COLORS["text_muted"]
        ).pack(side="left", padx=(0, 6))

        self._tamper_ct_btn = self._mk_tamper_btn(mitm_bar, "Zmień bit CT", lambda: self._tamper("CT"))
        self._tamper_tag_btn = self._mk_tamper_btn(mitm_bar, "Zmień bit Tag", lambda: self._tamper("TAG"))
        self._tamper_aad_btn = self._mk_tamper_btn(mitm_bar, "Zmień bit AAD", lambda: self._tamper("AAD"))
        self._restore_btn = ctk.CTkButton(
            mitm_bar,
            text="Przywróć",
            width=76,
            height=26,
            command=self._restore_packet,
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text"],
            text_color_disabled=COLORS["neutral_disabled_text"],
            hover_color=COLORS["border"],
            font=(FONT_FAMILY, 11),
        )
        self._restore_btn.pack(side="right")

        # Bob card
        bob = ctk.CTkFrame(flow, fg_color=COLORS["surface"], corner_radius=10)
        bob.grid(row=0, column=2, sticky="nsew", padx=(6, 0))
        self._card_header(bob, "Bob — Odbiorca", "Ma klucz K (cryptography)")

        self._bob_badge = ctk.CTkLabel(
            bob,
            text="Oczekiwanie na pakiet",
            font=(FONT_FAMILY, 11, "bold"),
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text_muted"],
            corner_radius=6,
            padx=10,
            pady=4,
            wraplength=260,
        )
        self._bob_badge.pack(fill="x", padx=12, pady=(2, 6))

        self._bob_box = ctk.CTkTextbox(
            bob,
            height=78,
            font=(MONO_FAMILY, 11),
            fg_color=COLORS["surface_alt"],
            text_color=COLORS["text"],
            wrap="word",
        )
        self._bob_box.pack(fill="x", padx=12, pady=(0, 4))
        self._bob_box.configure(state="disabled")

        self._bob_detail = ctk.CTkLabel(
            bob,
            text="",
            font=(FONT_FAMILY, 10),
            text_color=COLORS["text_muted"],
            wraplength=275,
            justify="left",
        )
        self._bob_detail.pack(anchor="w", padx=12, pady=(0, 8))

    # ------------------------------------------------------------------
    # Bottom row: Eve + Bit distribution histogram
    # ------------------------------------------------------------------
    def _build_bottom_row(self) -> None:
        bottom = ctk.CTkFrame(self, fg_color="transparent")
        bottom.grid(row=2, column=0, sticky="nsew")
        bottom.grid_columnconfigure(0, weight=2)
        bottom.grid_columnconfigure(1, weight=3)
        bottom.grid_rowconfigure(0, weight=1)

        # Eve panel
        eve = ctk.CTkFrame(bottom, fg_color=COLORS["surface"], corner_radius=10)
        eve.grid(row=0, column=0, sticky="nsew", padx=(0, 6), pady=(0, 4))
        eve.grid_rowconfigure(2, weight=1)
        eve.grid_columnconfigure(0, weight=1)

        ehdr = ctk.CTkFrame(eve, fg_color="transparent")
        ehdr.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 4))
        ctk.CTkLabel(
            ehdr,
            text="Eve — Podsłuch na torze (brak klucza K)",
            font=(FONT_FAMILY, 13, "bold"),
            text_color=COLORS["text"],
        ).pack(side="left")

        self._eve_badge = ctk.CTkLabel(
            eve,
            text="Oczekiwanie na pakiet",
            font=(FONT_FAMILY, 12, "bold"),
            fg_color=COLORS["neutral_bg"],
            text_color=COLORS["text_muted"],
            corner_radius=6,
            padx=10,
            pady=4,
        )
        self._eve_badge.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 6))

        self._eve_box = ctk.CTkTextbox(
            eve,
            font=(MONO_FAMILY, 11),
            fg_color=COLORS["surface_alt"],
            text_color=COLORS["text"],
            wrap="word",
        )
        self._eve_box.grid(row=2, column=0, sticky="nsew", padx=12, pady=(0, 6))
        self._eve_box.configure(state="disabled")

        self._eve_summary = ctk.CTkLabel(
            eve,
            text="Wyślij pakiet z STM32 lub w trybie offline, aby zobaczyć widok podsłuchu.",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
            wraplength=440,
            justify="left",
        )
        self._eve_summary.grid(row=3, column=0, sticky="w", padx=12, pady=(0, 10))

        # Histogram panel
        hist = ctk.CTkFrame(bottom, fg_color=COLORS["surface"], corner_radius=10)
        hist.grid(row=0, column=1, sticky="nsew", padx=(6, 0), pady=(0, 4))
        hist.grid_rowconfigure(1, weight=1)
        hist.grid_columnconfigure(0, weight=1)

        hbar = ctk.CTkFrame(hist, fg_color="transparent")
        hbar.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 4))

        ctk.CTkLabel(
            hbar,
            text="Histogram odebranej ramki",
            font=(FONT_FAMILY, 13, "bold"),
            text_color=COLORS["text"],
        ).pack(side="left", padx=(0, 12))

        self._hist_mode_var = ctk.StringVar(value=HIST_BITS)
        self._hist_mode_seg = ctk.CTkSegmentedButton(
            hbar,
            values=[HIST_BITS, HIST_BYTES, HIST_XOR],
            variable=self._hist_mode_var,
            command=lambda _v: self._render_histogram(),
            font=(FONT_FAMILY, 11),
        )
        self._hist_mode_seg.pack(side="left")

        self._entropy_lbl = ctk.CTkLabel(
            hbar,
            text="H = — bit/B",
            font=(MONO_FAMILY, 11, "bold"),
            text_color=COLORS["text_muted"],
        )
        self._entropy_lbl.pack(side="right")

        # Note: never assign self._canvas inside CTkFrame (reserved by CustomTkinter).
        self._hist_wrap = ctk.CTkFrame(hist, fg_color=COLORS["surface_alt"], corner_radius=8)
        self._hist_wrap.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 10))

        self._fig = Figure(figsize=(5.5, 3.0), dpi=100, layout="constrained")
        self._ax = self._fig.add_subplot(111)
        self._hist_canvas = FigureCanvasTkAgg(self._fig, master=self._hist_wrap)
        self._hist_canvas.get_tk_widget().pack(fill="both", expand=True, padx=4, pady=4)

    # ------------------------------------------------------------------
    # Small helpers
    # ------------------------------------------------------------------
    def _card_header(self, parent: ctk.CTkFrame, title: str, subtitle: str) -> None:
        ctk.CTkLabel(
            parent,
            text=title,
            font=(FONT_FAMILY, 13, "bold"),
            text_color=COLORS["text"],
        ).pack(anchor="w", padx=12, pady=(10, 0))
        ctk.CTkLabel(
            parent,
            text=subtitle,
            font=(FONT_FAMILY, 10),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=12, pady=(0, 4))

    def _mk_tamper_btn(self, parent: ctk.CTkFrame, text: str, cmd: Callable[[], None]) -> ctk.CTkButton:
        btn = ctk.CTkButton(
            parent,
            text=text,
            width=96,
            height=26,
            command=cmd,
            fg_color=COLORS["danger_disabled_bg"],
            hover_color=COLORS["danger"],
            text_color=COLORS["danger_disabled_text"],
            text_color_disabled=COLORS["neutral_disabled_text"],
            font=(FONT_FAMILY, 11),
        )
        btn.pack(side="left", padx=(0, 5))
        return btn

    def _set_textbox(self, box: ctk.CTkTextbox, text: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.configure(state="disabled")

    # ------------------------------------------------------------------
    # State & control handlers
    # ------------------------------------------------------------------
    def _on_algo_change(self) -> None:
        algo = self._algo_var.get()
        allowed = SUPPORTED_ALGOS.get(algo, ("SW",))
        self._hw_mode_seg.configure(values=list(allowed))
        if self._hw_mode_var.get() not in allowed:
            self._hw_mode_var.set(allowed[0])
        self._update_key_label()

    def _on_enc_mode_change(self) -> None:
        self.update_controls_state()
        self._update_fault_hint()

    def _update_fault_hint(self) -> None:
        if self._enc_mode_var.get() == MODE_PLAIN:
            self._fault_hint.configure(
                text="Tryb jawny — dane lecą bez szyfrowania i bez tagu auth.",
                text_color=COLORS["warning"],
            )
            return
        code = FAULT_LABEL_TO_CODE.get(self._fault_var.get(), FAULT_NONE)
        hints = {
            FAULT_NONE: "Klucz sesyjny K + losowe IV (TRNG) + tag AEAD.",
            FAULT_FAIL_OPEN: "Błąd init szyfru → cichy fallback do tekstu jawnego!",
            FAULT_ZERO_KEY: "Niezainicjowany klucz 0x00… (histogram nadal ~50/50!).",
            FAULT_REUSE_IV: "Stałe IV = 0x00… → wyślij ≥ 2 ramki i zobacz C1 ⊕ C2!",
        }
        color = COLORS["status_ok"] if code == FAULT_NONE else COLORS["warning"]
        self._fault_hint.configure(text=hints.get(code, ""), text_color=color)

    def _update_key_label(self) -> None:
        algo = self._algo_var.get()
        key = self._keys[algo]
        self._alice_key_lbl.configure(text=format_hex_grouped(key, group=2))

    def _rotate_key(self) -> None:
        algo = self._algo_var.get()
        self._keys[algo] = generate_demo_key(algo)
        self._prev_same_iv_packet = None
        self._update_key_label()
        self._on_log("app", f"Wygenerowano nowy klucz sesyjny dla {algo} ({len(self._keys[algo])} B).")

    def _reset_demo(self) -> None:
        self.stop_auto()
        self._orig_packet = None
        self._wire_packet = None
        self._prev_same_iv_packet = None
        self._tamper_notes.clear()
        self._last_xor_bytes = None
        self._alice_temp.configure(text="— °C")
        self._alice_meta.configure(text="VDDA: —  •  RAW: —  •  SEQ: —\nCzas szyfrowania: —")
        self._wire_badge.configure(text="Oczekiwanie", fg_color=COLORS["neutral_bg"], text_color=COLORS["text_muted"])
        self._set_textbox(self._wire_box, "")
        self._bob_badge.configure(text="Oczekiwanie na pakiet", fg_color=COLORS["neutral_bg"], text_color=COLORS["text_muted"])
        self._set_textbox(self._bob_box, "")
        self._bob_detail.configure(text="")
        self._eve_badge.configure(text="Oczekiwanie na pakiet", fg_color=COLORS["neutral_bg"], text_color=COLORS["text_muted"])
        self._set_textbox(self._eve_box, "")
        self._eve_summary.configure(text="Wyślij pakiet z STM32 lub w trybie offline, aby zobaczyć widok podsłuchu.")
        self._render_histogram()
        self.update_controls_state()

    def on_theme_changed(self) -> None:
        """Refresh Matplotlib histogram colors after Light/Dark toggle."""
        self._render_histogram()

    def on_connection_changed(self, connected: bool) -> None:
        """Auto-switch default source when STM32 connects or disconnects."""
        if connected:
            self._source_var.set(SRC_STM32)
        else:
            self.stop_auto()
            self._source_var.set(SRC_OFFLINE)
        self.update_controls_state()

    def update_controls_state(self) -> None:
        """Sync enable/disable states and high-contrast colors."""
        connected = self._is_connected()
        busy = self._is_busy()
        use_stm32 = self._source_var.get() == SRC_STM32
        enc_on = self._enc_mode_var.get() == MODE_ENC

        can_send = (not busy) and ((not use_stm32) or connected)
        self._send_btn.configure(
            state="normal" if can_send else "disabled",
            fg_color=COLORS["accent"] if can_send else COLORS["accent_disabled_bg"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
        )

        alg_disabled = busy or (not enc_on)
        self._algo_menu.configure(
            state="disabled" if alg_disabled else "normal",
            fg_color=COLORS["accent_disabled_bg"] if alg_disabled else COLORS["accent"],
            button_color=COLORS["accent_disabled_btn"] if alg_disabled else COLORS["accent_btn"],
            text_color="#FFFFFF",
            text_color_disabled=COLORS["accent_disabled_text"],
        )
        self._hw_mode_seg.configure(
            state="disabled" if alg_disabled else "normal",
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._fault_seg.configure(
            state="disabled" if alg_disabled else "normal",
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._new_key_btn.configure(
            state="disabled" if busy else "normal",
            fg_color=COLORS["neutral_disabled_bg"] if busy else COLORS["neutral_bg"],
            text_color_disabled=COLORS["neutral_disabled_text"],
        )

        has_pkt = self._wire_packet is not None
        has_enc = has_pkt and self._wire_packet.encrypted
        self._tamper_ct_btn.configure(
            state="normal" if has_pkt else "disabled",
            fg_color=COLORS["danger_disabled_bg"] if has_pkt else COLORS["neutral_disabled_bg"],
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._tamper_tag_btn.configure(
            state="normal" if has_enc else "disabled",
            fg_color=COLORS["danger_disabled_bg"] if has_enc else COLORS["neutral_disabled_bg"],
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        self._tamper_aad_btn.configure(
            state="normal" if has_pkt else "disabled",
            fg_color=COLORS["danger_disabled_bg"] if has_pkt else COLORS["neutral_disabled_bg"],
            text_color_disabled=COLORS["neutral_disabled_text"],
        )
        can_restore = has_pkt and bool(self._tamper_notes)
        self._restore_btn.configure(
            state="normal" if can_restore else "disabled",
            fg_color=COLORS["neutral_bg"] if can_restore else COLORS["neutral_disabled_bg"],
            text_color_disabled=COLORS["neutral_disabled_text"],
        )

    # ------------------------------------------------------------------
    # Sending / auto-streaming packets
    # ------------------------------------------------------------------
    def _on_auto_toggle(self) -> None:
        if self._auto_var.get():
            self._schedule_auto(immediate=True)
        else:
            self.stop_auto()

    def stop_auto(self) -> None:
        """Stop periodic 1-second packet streaming safely."""
        self._auto_var.set(False)
        if self._auto_job is not None:
            try:
                self.after_cancel(self._auto_job)
            except Exception:
                pass
            self._auto_job = None

    def _schedule_auto(self, immediate: bool = False) -> None:
        if self._auto_job is not None:
            try:
                self.after_cancel(self._auto_job)
            except Exception:
                pass
            self._auto_job = None
        if not self._auto_var.get():
            return
        delay = 50 if immediate else 1000
        self._auto_job = self.after(delay, self._auto_tick)

    def _auto_tick(self) -> None:
        self._auto_job = None
        if not self._auto_var.get():
            return
        if self._source_var.get() == SRC_STM32 and not self._is_connected():
            self.stop_auto()
            return
        if not self._is_busy():
            self.send_packet()
        self._schedule_auto(immediate=False)

    def send_packet(self) -> None:
        """Trigger one Vsense packet from STM32 (UART) or offline simulator."""
        encrypted = self._enc_mode_var.get() == MODE_ENC
        algo = self._algo_var.get()
        mode = self._hw_mode_var.get()
        allowed = SUPPORTED_ALGOS.get(algo, ("SW",))
        if mode not in allowed:
            mode = allowed[0]
        fault = FAULT_LABEL_TO_CODE.get(self._fault_var.get(), FAULT_NONE) if encrypted else FAULT_NONE
        key = self._keys[algo]

        if self._source_var.get() == SRC_STM32:
            if not self._is_connected():
                messagebox.showwarning(
                    "Brak połączenia",
                    "Połącz się z płytką STM32 albo przełącz źródło na „Offline (PC)”.",
                )
                return
            if self._is_busy():
                return
            key_hex = key.hex() if (encrypted and fault not in (FAULT_FAIL_OPEN, FAULT_ZERO_KEY)) else ""
            self._request_stm32(encrypted, algo, mode, fault, key_hex)
            return

        self._offline_seq += 1
        pkt = build_offline_packet(
            encrypted=encrypted,
            algo=algo,
            mode=mode,
            fault=fault,
            key=key,
            seq=self._offline_seq,
            prev_temp_c=self._last_temp_c,
            sysclk_hz=self._get_sysclk_hz(),
        )
        self._last_temp_c = pkt.temp_c
        self.handle_wire_packet(pkt)

    def handle_wire_packet(self, pkt: WirePacket) -> None:
        """Receive one fresh WirePacket from STM32 or offline simulation and refresh all panels."""
        # Track previous packet with identical IV for C1 XOR C2 attack demo.
        prev_same_iv: WirePacket | None = None
        if (
            self._orig_packet is not None
            and self._orig_packet.encrypted
            and pkt.encrypted
            and self._orig_packet.algo == pkt.algo
            and self._orig_packet.iv == pkt.iv
            and self._orig_packet.seq != pkt.seq
        ):
            prev_same_iv = self._orig_packet

        self._prev_same_iv_packet = prev_same_iv
        self._orig_packet = pkt
        self._wire_packet = pkt
        self._tamper_notes.clear()
        self._refresh_views()
        self.update_controls_state()

    def _tamper(self, target: str) -> None:
        if self._wire_packet is None:
            return
        self._wire_packet = tamper_packet(self._wire_packet, target)
        self._tamper_notes.append(target)
        self._on_log("warn", f"Demo MITM: zmieniono 1 bit w polu {target} (pakiet SEQ={self._wire_packet.seq}).")
        self._refresh_views()
        self.update_controls_state()

    def _restore_packet(self) -> None:
        if self._orig_packet is None:
            return
        self._wire_packet = self._orig_packet
        self._tamper_notes.clear()
        self._refresh_views()
        self.update_controls_state()

    # ------------------------------------------------------------------
    # Rendering Alice, Wire, Bob, Eve, Histogram
    # ------------------------------------------------------------------
    def _refresh_views(self) -> None:
        pkt = self._wire_packet
        if pkt is None:
            return

        # Alice
        self._alice_temp.configure(text=f"{pkt.temp_c:.1f} °C")
        time_str = (
            f"{format_int(pkt.cyc)} cyc ({pkt.us} µs)"
            if pkt.encrypted
            else "0 cyc (brak szyfrowania)"
        )
        self._alice_meta.configure(
            text=(
                f"Źródło: {pkt.source}  •  SEQ: {pkt.seq} ({pkt.received_at})\n"
                f"VDDA: {pkt.vdda_mv} mV  •  RAW: {pkt.raw_temp}\n"
                f"Szyfrowanie ({pkt.algo} {pkt.mode}): {time_str}"
            )
        )
        self._update_key_label()

        # Wire
        if self._tamper_notes:
            self._wire_badge.configure(
                text=f"ZMODYFIKOWANO ({', '.join(sorted(set(self._tamper_notes)))})",
                fg_color=COLORS["danger_bg"],
                text_color=COLORS["danger_text"],
            )
        elif pkt.encrypted:
            fault_lbl = FAULT_CODE_TO_LABEL.get(pkt.fault, pkt.fault)
            txt = f"AEAD • {pkt.algo}" if pkt.fault == FAULT_NONE else f"BŁĄD INIT: {fault_lbl}"
            bg = COLORS["success_bg"] if pkt.fault == FAULT_NONE else COLORS["warning_bg"]
            fg = COLORS["success_text"] if pkt.fault == FAULT_NONE else COLORS["warning_text"]
            self._wire_badge.configure(text=txt, fg_color=bg, text_color=fg)
        else:
            self._wire_badge.configure(
                text="NIESZYFROWANA (jawna)",
                fg_color=COLORS["warning_bg"],
                text_color=COLORS["warning_text"],
            )

        aad_ascii = pkt.aad.decode("utf-8", errors="replace")
        if pkt.encrypted:
            wire_txt = (
                f"IV  ({len(pkt.iv):2d} B): {format_hex_grouped(pkt.iv, 2)}\n"
                f"AAD ({len(pkt.aad):2d} B): {aad_ascii}\n"
                f"CT  ({len(pkt.ct):2d} B): {format_hex_grouped(pkt.ct, 2)}\n"
                f"TAG ({len(pkt.tag):2d} B): {format_hex_grouped(pkt.tag, 2)}"
            )
        else:
            wire_txt = (
                f"AAD ({len(pkt.aad):2d} B): {aad_ascii}\n"
                f"DANE({len(pkt.ct):2d} B) [TEXT]: {pkt.ct.decode('utf-8', errors='replace')}\n"
                f"DANE({len(pkt.ct):2d} B) [HEX ]: {format_hex_grouped(pkt.ct, 2)}"
            )
        self._set_textbox(self._wire_box, wire_txt)

        # Bob
        bob_key = self._keys[pkt.algo]
        bob = bob_receive(pkt, bob_key)
        if bob.authenticated:
            self._bob_badge.configure(text=bob.status_text, fg_color=COLORS["success_bg"], text_color=COLORS["success_text"])
        elif not bob.ok:
            self._bob_badge.configure(text=bob.status_text, fg_color=COLORS["danger_bg"], text_color=COLORS["danger_text"])
        else:
            self._bob_badge.configure(text=bob.status_text, fg_color=COLORS["warning_bg"], text_color=COLORS["warning_text"])
        self._set_textbox(self._bob_box, bob.decoded_text if bob.ok else "— pakiet odrzucony —")
        self._bob_detail.configure(text=bob.detail)

        # Eve
        eve = eve_intercept(pkt, prev_same_iv=self._prev_same_iv_packet)
        self._last_xor_bytes = eve.xor_with_prev
        if eve.can_read_directly:
            self._eve_badge.configure(
                text="NARUSZENIE POUFNOŚCI — treść jawna!",
                fg_color=COLORS["danger_bg"],
                text_color=COLORS["danger_text"],
            )
            self._set_textbox(
                self._eve_box,
                f"Odczyt wprost:\n{eve.recovered_text}\n\nAAD (jawne): {aad_ascii}",
            )
        elif eve.cracked_by_zero_key:
            self._eve_badge.configure(
                text="ZŁAMANO KLUCZEM 0x00…!",
                fg_color=COLORS["danger_bg"],
                text_color=COLORS["danger_text"],
            )
            self._set_textbox(
                self._eve_box,
                f"Odszyfrowano kluczem zerowym (0x00…):\n{eve.recovered_text}\n\n"
                f"Szyfrogram wygląda losowo:\n{format_hex_grouped(pkt.ct, 2)}",
            )
        elif eve.xor_with_prev is not None:
            self._eve_badge.configure(
                text=f"WYCIEK REUSE IV (prefiks zerowy: {eve.leading_zero_xor_bytes} B)",
                fg_color=COLORS["warning_bg"],
                text_color=COLORS["warning_text"],
            )
            self._set_textbox(
                self._eve_box,
                f"Podgląd tekstu CT: {eve.raw_text_preview}\n\n"
                f"C1 ⊕ C2 = P1 ⊕ P2:\n{format_hex_grouped(eve.xor_with_prev, 2)}",
            )
        else:
            self._eve_badge.configure(
                text="DANE POUFNE — brak dostępu do treści",
                fg_color=COLORS["success_bg"],
                text_color=COLORS["success_text"],
            )
            self._set_textbox(
                self._eve_box,
                f"Podgląd ASCII/UTF-8:\n{eve.raw_text_preview}\n\n"
                f"Surowy szyfrogram (HEX):\n{format_hex_grouped(pkt.ct, 2)}\n\n"
                f"AAD (jawne): {aad_ascii}",
            )
        self._eve_summary.configure(text=eve.summary)

        self._render_histogram()

    def _render_histogram(self) -> None:
        mode = self._get_appearance()
        pal = MATPLOTLIB_PALETTES[mode]
        self._ax.clear()
        self._fig.set_facecolor(pal["fig_bg"])
        self._ax.set_facecolor(pal["ax_bg"])
        self._ax.tick_params(colors=pal["text"], labelsize=9)
        for spine in self._ax.spines.values():
            spine.set_color(pal["spine"])
        self._ax.grid(True, axis="y", color=pal["grid"], linestyle="--", linewidth=0.7, alpha=0.8)
        self._ax.set_axisbelow(True)

        pkt = self._wire_packet
        if pkt is None or not pkt.ct:
            self._entropy_lbl.configure(text="H = — bit/B")
            self._ax.set_xticks([])
            self._ax.set_yticks([])
            self._ax.grid(False)
            self._ax.text(
                0.5, 0.5, "Wyślij pakiet, aby zobaczyć rozkład bitów.",
                ha="center", va="center", transform=self._ax.transAxes,
                color=pal["muted"], fontsize=11,
            )
            self._hist_canvas.draw_idle()
            return

        view = self._hist_mode_var.get()
        if view == HIST_XOR:
            if not self._last_xor_bytes:
                self._entropy_lbl.configure(text="H = — bit/B")
                self._ax.set_xticks([])
                self._ax.set_yticks([])
                self._ax.grid(False)
                self._ax.text(
                    0.5, 0.5,
                    "Brak danych C1 ⊕ C2.\nUstaw „Reuse IV” i wyślij co najmniej 2 pakiety.",
                    ha="center", va="center", transform=self._ax.transAxes,
                    color=pal["muted"], fontsize=10.5,
                )
                self._hist_canvas.draw_idle()
                return

            xvals = list(range(len(self._last_xor_bytes)))
            yvals = list(self._last_xor_bytes)
            zero_cnt = sum(1 for v in yvals if v == 0)
            st = compute_bit_stats(self._last_xor_bytes)
            self._entropy_lbl.configure(
                text=f"Zera: {zero_cnt}/{len(yvals)} B  •  H = {st.entropy_bits:.2f} bit/B"
            )
            bar_color = "#F59E0B" if mode == "dark" else "#D97706"
            self._ax.bar(xvals, yvals, color=bar_color, width=0.85)
            max_y = max(yvals) if yvals else 1
            self._ax.set_ylim(0, max(16.0, max_y * 1.28))
            self._ax.set_xlabel("Pozycja bajtu w ramce", color=pal["text"], fontsize=9.5)
            self._ax.set_ylabel("Wartość C1 ⊕ C2", color=pal["text"], fontsize=9.5)
            self._ax.set_title(
                f"C1 ⊕ C2 = P1 ⊕ P2  (identyczne bajty: {zero_cnt}/{len(yvals)})",
                color=pal["text"], fontsize=10.5, fontweight="bold", pad=6,
            )
            self._hist_canvas.draw_idle()
            return

        st = compute_bit_stats(pkt.ct)
        self._entropy_lbl.configure(text=f"H = {st.entropy_bits:.2f} bit/B ({st.total_bytes} B)")

        if view == HIST_BITS:
            colors = (
                ["#0284C7", "#4338CA"] if pkt.encrypted else ["#B45309", "#9A3412"]
            )
            bars = self._ax.bar(["Bit 0", "Bit 1"], [st.zero_pct, st.one_pct], width=0.5, color=colors)
            self._ax.axhline(50.0, color=pal["muted"], linestyle="--", linewidth=1.2, label="Ideał 50%")
            self._ax.set_ylim(0, max(72.0, st.zero_pct + 12.0, st.one_pct + 12.0))
            self._ax.set_ylabel("Udział [%]", color=pal["text"], fontsize=9.5)
            kind = "szyfrogramu" if pkt.encrypted else "tekstu jawnego"
            self._ax.set_title(
                f"Rozkład bitów {kind} ({st.total_bits} bitów)",
                color=pal["text"], fontsize=10.5, fontweight="bold", pad=6,
            )
            for bar, cnt, pct in zip(bars, (st.zeros, st.ones), (st.zero_pct, st.one_pct)):
                self._ax.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    pct * 0.5,
                    f"{pct:.1f}%\n({cnt})",
                    ha="center", va="center",
                    fontsize=10.5, fontweight="bold", color="#FFFFFF",
                )
            self._ax.legend(
                loc="upper right", fontsize=8.5,
                facecolor=pal["legend_bg"], edgecolor=pal["legend_edge"], labelcolor=pal["text"],
            )
        else:
            labels = [f"{i:X}x" for i in range(16)]
            color = "#34D399" if (pkt.encrypted and mode == "dark") else "#059669" if pkt.encrypted else "#F59E0B"
            self._ax.bar(labels, st.bins_16, color=color, width=0.78)
            self._ax.set_xlabel("Przedział wartości bajtu (HEX)", color=pal["text"], fontsize=9.5)
            self._ax.set_ylabel("Liczba bajtów", color=pal["text"], fontsize=9.5)
            kind = "szyfrogramu" if pkt.encrypted else "tekstu jawnego (ASCII)"
            self._ax.set_title(
                f"Rozkład bajtów {kind}",
                color=pal["text"], fontsize=10.5, fontweight="bold", pad=6,
            )
            self._ax.set_ylim(0, max(st.bins_16) * 1.25 + 1)

        self._hist_canvas.draw_idle()
