"""CSV persistence helpers independent of CLI prompts or GUI file dialogs."""

from collections.abc import Sequence
import csv
from pathlib import Path
from typing import Any


def save_csv(path: str | Path, rows: Sequence[dict[str, Any]]) -> Path:
    """Write benchmark result rows to a UTF-8 CSV file and return its Path."""
    if not rows:
        raise ValueError("Brak danych benchmarku do zapisania w pliku CSV.")

    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return out_path
