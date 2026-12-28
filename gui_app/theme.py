"""Shared visual theme, colors, fonts, and formatting helpers for the benchmark GUI."""

from typing import Any

FONT_FAMILY = "Segoe UI"
MONO_FAMILY = "Consolas"

COLORS: dict[str, tuple[str, str]] = {
    "bg": ("#F1F5F9", "#0F172A"),
    "surface": ("#FFFFFF", "#1E293B"),
    "surface_alt": ("#F8FAFC", "#162032"),
    "border": ("#CBD5E1", "#475569"),
    "text": ("#0F172A", "#F8FAFC"),
    "text_muted": ("#475569", "#CBD5E1"),
    "accent": ("#1D4ED8", "#2563EB"),
    "accent_hover": ("#1E40AF", "#1D4ED8"),
    "accent_btn": ("#1E40AF", "#1D4ED8"),
    "accent_disabled_bg": ("#DBEAFE", "#1E3A5F"),
    "accent_disabled_btn": ("#BFDBFE", "#284B7A"),
    "accent_disabled_text": ("#1E3A8A", "#E0F2FE"),
    "success": ("#047857", "#047857"),
    "success_hover": ("#065F46", "#065F46"),
    "success_text": ("#064E3B", "#ECFDF5"),
    "success_bg": ("#A7F3D0", "#065F46"),
    "success_disabled_bg": ("#D1FAE5", "#143D32"),
    "success_disabled_text": ("#064E3B", "#D1FAE5"),
    "warning": ("#B45309", "#F59E0B"),
    "warning_text": ("#78350F", "#FEF3C7"),
    "warning_bg": ("#FDE68A", "#78350F"),
    "danger": ("#B91C1C", "#DC2626"),
    "danger_hover": ("#991B1B", "#B91C1C"),
    "danger_text": ("#7F1D1D", "#FEE2E2"),
    "danger_bg": ("#FECACA", "#7F1D1D"),
    "danger_disabled_bg": ("#FECACA", "#5C2626"),
    "danger_disabled_text": ("#450A0A", "#FEE2E2"),
    "neutral_bg": ("#E2E8F0", "#334155"),
    "neutral_disabled_bg": ("#F1F5F9", "#243044"),
    "neutral_disabled_text": ("#475569", "#CBD5E1"),
    "status_ok": ("#047857", "#34D399"),
}

# Colorblind-friendly series palette: (light_hex, dark_hex, display_label)
SERIES_STYLE: dict[tuple[str, str], tuple[str, str, str]] = {
    ("AES128_GCM", "SW"): ("#0284C7", "#38BDF8", "AES-128-GCM SW"),
    ("AES128_GCM", "HW"): ("#4338CA", "#818CF8", "AES-128-GCM HW"),
    ("AES256_GCM", "SW"): ("#CA8A04", "#FACC15", "AES-256-GCM SW"),
    ("AES256_GCM", "HW"): ("#EA580C", "#FB923C", "AES-256-GCM HW"),
    ("CHACHA20_POLY1305", "SW"): ("#059669", "#34D399", "ChaCha20-Poly1305 SW"),
}

ALGO_SHORT_LABEL: dict[str, str] = {
    "AES128_GCM": "AES-128-GCM",
    "AES256_GCM": "AES-256-GCM",
    "CHACHA20_POLY1305": "ChaCha20-Poly1305",
}

TEST_SCOPE_DESCRIPTIONS: dict[str, str] = {
    "ALL": (
        "Pełna walidacja przed pomiarem: KAT (NIST SP 800-38D, RFC 8439), "
        "wzorce 256 B (0x00, 0xFF, 0xA5, HAL_RNG), przypadki brzegowe "
        "(AAD, 65536/65537 B, testy negatywne, fallback SW) oraz sprzętowy CRC-32."
    ),
    "AES": (
        "Pełny pakiet AES-128/256-GCM (SW + HW): KAT NIST SP 800-38D (TC1-TC4, TC13-TC16), "
        "wzorce 256 B (0x00, 0xFF, 0xA5, HAL_RNG), AAD, bufory 65536/65537 B, testy negatywne "
        "i fallback SW (bez ChaCha20)."
    ),
    "EDGE": (
        "Wzorce 256 B (0x00, 0xFF, 0xA5, RNG), AAD (13 B, niewyrównany, 128 B), "
        "duże bufory 65536 B / 65537 B, testy negatywne autoryzacji oraz fallback HW -> SW."
    ),
    "CHACHA": (
        "Pełny pakiet ChaCha20-Poly1305 (SW): KAT RFC 8439, zgodność streaming <-> one-shot, "
        "wzorce 0x00/0xFF/0xA5/RNG, przypadki brzegowe i testy negatywne."
    ),
    "CRC": (
        "Weryfikacja sprzętowego CRC-32 (IEEE 802.3) dla długości 0 B, 1 B, 2 B, 3 B i 9 B "
        "(w tym niewyrównany wskaźnik)."
    ),
}

MATPLOTLIB_PALETTES: dict[str, dict[str, str]] = {
    "dark": {
        "fig_bg": "#1E293B",
        "ax_bg": "#0F172A",
        "text": "#F1F5F9",
        "muted": "#94A3B8",
        "grid": "#334155",
        "spine": "#475569",
        "legend_bg": "#1E293B",
        "legend_edge": "#475569",
    },
    "light": {
        "fig_bg": "#FFFFFF",
        "ax_bg": "#F8FAFC",
        "text": "#0F172A",
        "muted": "#475569",
        "grid": "#CBD5E1",
        "spine": "#94A3B8",
        "legend_bg": "#FFFFFF",
        "legend_edge": "#CBD5E1",
    },
}

TREEVIEW_PALETTES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#0F172A",
        "fg": "#F1F5F9",
        "alt": "#162032",
        "heading_bg": "#1E293B",
        "heading_fg": "#E2E8F0",
        "heading_active": "#334155",
        "selected_bg": "#2563EB",
        "selected_fg": "#FFFFFF",
        "border": "#334155",
    },
    "light": {
        "bg": "#FFFFFF",
        "fg": "#0F172A",
        "alt": "#F8FAFC",
        "heading_bg": "#E2E8F0",
        "heading_fg": "#0F172A",
        "heading_active": "#CBD5E1",
        "selected_bg": "#2563EB",
        "selected_fg": "#FFFFFF",
        "border": "#CBD5E1",
    },
}

LOG_TAG_COLORS: dict[str, dict[str, str]] = {
    "dark": {
        "mcu": "#7DD3FC",
        "cmd": "#C4B5FD",
        "ok": "#6EE7B7",
        "warn": "#FCD34D",
        "err": "#FCA5A5",
        "app": "#E2E8F0",
    },
    "light": {
        "mcu": "#0369A1",
        "cmd": "#6D28D9",
        "ok": "#047857",
        "warn": "#B45309",
        "err": "#B91C1C",
        "app": "#0F172A",
    },
}


def pick_color(color_tuple: tuple[str, str], mode: str) -> str:
    """Resolve a (light, dark) color pair for the active appearance mode."""
    return color_tuple[1] if mode == "dark" else color_tuple[0]


def series_color(algo: str, mode: str, appearance: str) -> str:
    """Return high-contrast plot color for an (algo, mode) series."""
    style = SERIES_STYLE.get((algo, mode))
    if style is None:
        return "#60A5FA" if appearance == "dark" else "#2563EB"
    return style[1] if appearance == "dark" else style[0]


def series_label(algo: str, mode: str) -> str:
    """Return human-readable label for an (algo, mode) series."""
    style = SERIES_STYLE.get((algo, mode))
    if style is not None:
        return style[2]
    return f"{algo} {mode}"


def format_int(val: Any) -> str:
    """Format an integer with thin space thousands separator for crisp readability."""
    try:
        return f"{int(val):,}".replace(",", " ")
    except (TypeError, ValueError):
        return "-"


def format_speedup(val: float | None) -> str:
    """Format HW/SW speedup ratio."""
    if val is None or val <= 0:
        return "-"
    return f"{val:.2f}×"


def parse_size_list(raw: str, min_size: int = 0, max_size: int = 65536) -> list[int]:
    """Parse a comma/space-separated payload size list and preserve unique sorted order."""
    tokens = [tok.strip() for tok in raw.replace(";", ",").replace(" ", ",").split(",") if tok.strip()]
    if not tokens:
        raise ValueError("Podaj co najmniej jeden rozmiar pakietu w bajtach.")

    sizes: list[int] = []
    seen: set[int] = set()
    for tok in tokens:
        try:
            val = int(tok)
        except ValueError as exc:
            raise ValueError(f"Nieprawidłowy rozmiar: '{tok}'.") from exc
        if not min_size <= val <= max_size:
            raise ValueError(f"Rozmiar {val} B poza zakresem {min_size}..{max_size} B.")
        if val not in seen:
            seen.add(val)
            sizes.append(val)
    sizes.sort()
    return sizes
