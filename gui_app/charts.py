"""Interactive Matplotlib chart panel embedded inside CustomTkinter."""

from collections.abc import Sequence
from datetime import datetime
from tkinter import filedialog, messagebox
from typing import Callable

import customtkinter as ctk
import matplotlib

matplotlib.use("TkAgg")
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from crypto_core import SweepPoint, compute_speedup_map, unscale_std_cyc
from gui_app.theme import (
    ALGO_SHORT_LABEL,
    COLORS,
    FONT_FAMILY,
    MATPLOTLIB_PALETTES,
    series_color,
    series_label,
)

CHART_THROUGHPUT = "Przepustowość [KiB/s]"
CHART_CPB = "Cykle / bajt [cyc/B]"
CHART_CYCLES = "Czas [cyc] (±std)"
CHART_SPEEDUP = "Speedup HW / SW"
CHART_TYPES = [CHART_THROUGHPUT, CHART_CPB, CHART_CYCLES, CHART_SPEEDUP]


class BenchmarkChartPanel(ctk.CTkFrame):
    """Reusable Matplotlib chart container supporting live benchmark updates and PNG export."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        get_appearance_mode: Callable[[], str],
        **kwargs,
    ) -> None:
        super().__init__(master, fg_color=COLORS["surface"], corner_radius=10, **kwargs)
        self._get_appearance = get_appearance_mode
        self._points: list[SweepPoint] = []
        self._dirty = False

        self._chart_var = ctk.StringVar(value=CHART_THROUGHPUT)
        self._dir_var = ctk.StringVar(value="ENC + DEC")
        self._log_x_var = ctk.BooleanVar(value=True)
        self._log_y_var = ctk.BooleanVar(value=False)

        self._build_toolbar()
        self._build_canvas()
        self.render()

    def _build_toolbar(self) -> None:
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=12, pady=(10, 4))

        self._type_selector = ctk.CTkSegmentedButton(
            bar,
            values=CHART_TYPES,
            variable=self._chart_var,
            command=lambda _v: self.render(),
            font=(FONT_FAMILY, 12),
        )
        self._type_selector.pack(side="left", padx=(0, 12))

        self._dir_selector = ctk.CTkSegmentedButton(
            bar,
            values=["ENC", "DEC", "ENC + DEC"],
            variable=self._dir_var,
            command=lambda _v: self.render(),
            font=(FONT_FAMILY, 12),
        )
        self._dir_selector.pack(side="left", padx=(0, 12))

        self._save_btn = ctk.CTkButton(
            bar,
            text="Zapisz PNG",
            width=105,
            command=self.export_png,
            font=(FONT_FAMILY, 12, "bold"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
        )
        self._save_btn.pack(side="right")

        subbar = ctk.CTkFrame(self, fg_color="transparent")
        subbar.pack(fill="x", padx=12, pady=(0, 6))

        self._log_x_switch = ctk.CTkSwitch(
            subbar,
            text="Równe odstępy osi X (log)",
            variable=self._log_x_var,
            command=self.render,
            font=(FONT_FAMILY, 12),
        )
        self._log_x_switch.pack(side="left", padx=(0, 18))

        self._log_y_switch = ctk.CTkSwitch(
            subbar,
            text="Skala log Y",
            variable=self._log_y_var,
            command=self.render,
            font=(FONT_FAMILY, 12),
        )
        self._log_y_switch.pack(side="left", padx=(0, 18))

        self._hint_label = ctk.CTkLabel(
            subbar,
            text="Linia ciągła: ENC  •  Linia przerywana: DEC",
            font=(FONT_FAMILY, 11),
            text_color=COLORS["text_muted"],
        )
        self._hint_label.pack(side="right")

    def _build_canvas(self) -> None:
        self._mpl_wrap = ctk.CTkFrame(self, fg_color=COLORS["surface_alt"], corner_radius=8)
        self._mpl_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self._fig = Figure(figsize=(8.5, 4.8), dpi=100, layout="constrained")
        self._ax = self._fig.add_subplot(111)
        self._mpl_canvas = FigureCanvasTkAgg(self._fig, master=self._mpl_wrap)
        self._mpl_canvas.get_tk_widget().pack(fill="both", expand=True, padx=4, pady=4)

    def set_points(self, points: Sequence[SweepPoint], redraw: bool = True) -> None:
        """Update chart dataset and optionally redraw immediately."""
        self._points = list(points)
        if redraw:
            self.render()
        else:
            self._dirty = True

    def render_if_dirty(self) -> None:
        """Redraw only when points changed while the chart tab was hidden."""
        if self._dirty:
            self.render()

    def _filtered_points(self) -> list[SweepPoint]:
        mode = self._dir_var.get()
        if mode == "ENC + DEC":
            return self._points
        return [pt for pt in self._points if pt.direction == mode]

    def _apply_axes_theme(self, mode: str) -> dict[str, str]:
        pal = MATPLOTLIB_PALETTES[mode]
        self._fig.set_facecolor(pal["fig_bg"])
        self._ax.set_facecolor(pal["ax_bg"])
        self._ax.tick_params(colors=pal["text"], which="both", labelsize=9.5)
        for spine in self._ax.spines.values():
            spine.set_color(pal["spine"])
        self._ax.grid(True, which="major", color=pal["grid"], linestyle="--", linewidth=0.7, alpha=0.8)
        self._ax.set_axisbelow(True)
        return pal

    def render(self) -> None:
        """Render the selected chart type from current benchmark points."""
        self._dirty = False
        mode = self._get_appearance()
        self._ax.clear()
        pal = self._apply_axes_theme(mode)

        chart_type = self._chart_var.get()
        filtered = self._filtered_points()

        if chart_type == CHART_SPEEDUP:
            self._log_x_switch.configure(state="disabled")
            self._log_y_switch.configure(state="disabled")
            self._hint_label.configure(text="Speedup = średnie cykle SW / średnie cykle HW")
            self._render_speedup(filtered, mode, pal)
        else:
            self._log_x_switch.configure(state="normal")
            self._log_y_switch.configure(state="normal")
            self._hint_label.configure(text="Linia ciągła (●): ENC  •  Linia przerywana (■): DEC")
            self._render_lines(filtered, chart_type, mode, pal)

        self._mpl_canvas.draw_idle()

    def _render_lines(
        self,
        points: list[SweepPoint],
        chart_type: str,
        mode: str,
        pal: dict[str, str],
    ) -> None:
        if chart_type in (CHART_THROUGHPUT, CHART_CPB):
            points = [pt for pt in points if pt.size > 0]

        if not points:
            self._draw_empty(
                "Brak danych do wyświetlenia.\nUruchom benchmark lub wczytaj plik CSV.",
                pal,
            )
            return

        sizes = sorted({pt.size for pt in points})
        use_cat_x = self._log_x_var.get()
        size_to_x = {sz: idx for idx, sz in enumerate(sizes)} if use_cat_x else {sz: sz for sz in sizes}

        grouped: dict[tuple[str, str, str], list[SweepPoint]] = {}
        for pt in points:
            grouped.setdefault((pt.algo, pt.mode, pt.direction), []).append(pt)

        # Deterministic legend order matching SUPPORTED_ALGOS style.
        order = [
            "AES128_GCM",
            "AES256_GCM",
            "CHACHA20_POLY1305",
        ]

        def sort_key(k: tuple[str, str, str]) -> tuple[int, int, int]:
            algo, alg_mode, direction = k
            a_idx = order.index(algo) if algo in order else 99
            m_idx = 0 if alg_mode == "SW" else 1
            d_idx = 0 if direction == "ENC" else 1
            return (a_idx, m_idx, d_idx)

        directions_present = {k[2] for k in grouped}
        multi_dir = len(directions_present) > 1

        for key in sorted(grouped.keys(), key=sort_key):
            algo, alg_mode, direction = key
            pts = sorted(grouped[key], key=lambda p: p.size)
            xs = [size_to_x[p.size] for p in pts]
            color = series_color(algo, alg_mode, mode)
            linestyle = "-" if direction == "ENC" else "--"
            marker = "o" if direction == "ENC" else "s"
            base_lbl = series_label(algo, alg_mode)
            lbl = f"{base_lbl} ({direction})" if multi_dir else base_lbl

            if chart_type == CHART_THROUGHPUT:
                ys = [p.metrics.throughput_kbs for p in pts]
                self._ax.plot(
                    xs, ys, label=lbl, color=color, linestyle=linestyle,
                    marker=marker, linewidth=2.1, markersize=6,
                )
            elif chart_type == CHART_CPB:
                ys = [p.metrics.cpb for p in pts]
                self._ax.plot(
                    xs, ys, label=lbl, color=color, linestyle=linestyle,
                    marker=marker, linewidth=2.1, markersize=6,
                )
            else:
                ys = [float(p.response.get("avg_cyc", 0)) for p in pts]
                yerr = [unscale_std_cyc(p.response) for p in pts]
                self._ax.errorbar(
                    xs, ys, yerr=yerr, label=lbl, color=color, linestyle=linestyle,
                    marker=marker, linewidth=2.0, markersize=5.5, capsize=3.5, elinewidth=1.3,
                )

        if use_cat_x:
            self._ax.set_xticks(list(range(len(sizes))))
            self._ax.set_xticklabels([str(sz) for sz in sizes])
            self._ax.set_xlabel("Rozmiar danych [B] (oś rozmieszczona równomiernie)", color=pal["text"], fontsize=10.5)
        else:
            self._ax.set_xlabel("Rozmiar danych [B]", color=pal["text"], fontsize=10.5)

        if chart_type == CHART_THROUGHPUT:
            self._ax.set_ylabel("Przepustowość [KiB/s]", color=pal["text"], fontsize=10.5)
            self._ax.set_title("Przepustowość operacji AEAD względem rozmiaru danych", color=pal["text"], fontsize=12, fontweight="bold", pad=10)
        elif chart_type == CHART_CPB:
            self._ax.set_ylabel("Koszt [cyc/B]", color=pal["text"], fontsize=10.5)
            self._ax.set_title("Koszt w cyklach CPU na bajt względem rozmiaru danych", color=pal["text"], fontsize=12, fontweight="bold", pad=10)
        else:
            self._ax.set_ylabel("Średni czas wykonania [cyc] ± std", color=pal["text"], fontsize=10.5)
            self._ax.set_title("Liczba cykli CPU (DWT) z odchyleniem standardowym", color=pal["text"], fontsize=12, fontweight="bold", pad=10)

        if self._log_y_var.get():
            has_nonpos = any(
                (
                    p.metrics.throughput_kbs <= 0
                    if chart_type == CHART_THROUGHPUT
                    else p.metrics.cpb <= 0
                    if chart_type == CHART_CPB
                    else float(p.response.get("avg_cyc", 0)) <= 0
                )
                for p in points
            )
            if not has_nonpos:
                self._ax.set_yscale("log")
            else:
                self._ax.set_ylim(bottom=0)
        else:
            self._ax.set_ylim(bottom=0)

        legend = self._ax.legend(
            loc="best",
            fontsize=8.8,
            facecolor=pal["legend_bg"],
            edgecolor=pal["legend_edge"],
            labelcolor=pal["text"],
            framealpha=0.92,
        )
        if legend is not None:
            legend.get_frame().set_linewidth(0.8)

    def _render_speedup(
        self,
        points: list[SweepPoint],
        mode: str,
        pal: dict[str, str],
    ) -> None:
        speedups = compute_speedup_map(points)
        if not speedups:
            self._draw_empty(
                "Brak par SW i HW do obliczenia przyspieszenia.\nUruchom serię AES-128-GCM / AES-256-GCM lub porównanie.",
                pal,
            )
            return

        sizes = sorted({sz for (_algo, _dir, sz) in speedups})
        bar_groups = sorted(
            {(algo, direction) for (algo, direction, _sz) in speedups},
            key=lambda x: (x[0], 0 if x[1] == "ENC" else 1),
        )
        n_groups = len(bar_groups)
        group_width = 0.78
        bar_w = group_width / max(n_groups, 1)
        ymax = max(speedups.values()) * (1.28 if n_groups > 2 else 1.18)
        y_pad = max(ymax, 1.5) * 0.015

        base_x = list(range(len(sizes)))
        for idx, (algo, direction) in enumerate(bar_groups):
            offset = (idx - (n_groups - 1) / 2.0) * bar_w
            xs = [bx + offset for bx in base_x]
            heights = [speedups.get((algo, direction, sz), 0.0) for sz in sizes]
            color = series_color(algo, "HW", mode)
            alpha = 0.95 if direction == "ENC" else 0.65
            hatch = "" if direction == "ENC" else "//"
            lbl = f"{ALGO_SHORT_LABEL.get(algo, algo)} ({direction})"
            bars = self._ax.bar(
                xs, heights, width=bar_w * 0.92, label=lbl,
                color=color, alpha=alpha, hatch=hatch, edgecolor=pal["fig_bg"], linewidth=0.6,
            )
            for bar, h in zip(bars, heights):
                if h > 0:
                    self._ax.text(
                        bar.get_x() + bar.get_width() / 2.0,
                        h + y_pad,
                        f"{h:.1f}×",
                        ha="center",
                        va="bottom",
                        fontsize=7.8,
                        color=pal["text"],
                        rotation=0 if n_groups <= 2 else 90,
                    )

        self._ax.axhline(1.0, color=pal["muted"], linestyle=":", linewidth=1.1, label="1.0× (brak zysku)")
        self._ax.set_xticks(base_x)
        self._ax.set_xticklabels([str(sz) for sz in sizes])
        self._ax.set_xlabel("Rozmiar danych [B]", color=pal["text"], fontsize=10.5)
        self._ax.set_ylabel("Przyspieszenie SW / HW [×]", color=pal["text"], fontsize=10.5)
        self._ax.set_title("Przyspieszenie akceleratora sprzętowego AES-GCM względem SW", color=pal["text"], fontsize=12, fontweight="bold", pad=10)
        self._ax.set_ylim(0, max(ymax, 1.5))

        legend = self._ax.legend(
            loc="best",
            fontsize=8.8,
            facecolor=pal["legend_bg"],
            edgecolor=pal["legend_edge"],
            labelcolor=pal["text"],
            framealpha=0.92,
        )
        if legend is not None:
            legend.get_frame().set_linewidth(0.8)

    def _draw_empty(self, text: str, pal: dict[str, str]) -> None:
        self._ax.set_xticks([])
        self._ax.set_yticks([])
        self._ax.grid(False)
        self._ax.text(
            0.5, 0.5, text,
            ha="center", va="center",
            transform=self._ax.transAxes,
            fontsize=11.5,
            color=pal["muted"],
        )

    def export_png(self) -> None:
        """Prompt user for a destination path and save the active chart as PNG."""
        if not self._points:
            messagebox.showinfo("Eksport PNG", "Brak danych do wyeksportowania na wykresie.")
            return

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            title="Zapisz wykres jako PNG",
            defaultextension=".png",
            initialfile=f"benchmark_wykres_{stamp}.png",
            filetypes=[("Obraz PNG", "*.png"), ("Wszystkie pliki", "*.*")],
        )
        if not path:
            return
        try:
            self.render()
            self._fig.savefig(path, dpi=150, facecolor=self._fig.get_facecolor())
            messagebox.showinfo("Eksport PNG", f"Zapisano wykres:\n{path}")
        except OSError as exc:
            messagebox.showerror("Błąd zapisu PNG", str(exc))
