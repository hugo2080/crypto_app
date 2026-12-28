"""CSV persistence helpers independent of CLI prompts or GUI file dialogs."""

from collections.abc import Sequence
import csv
from pathlib import Path
from typing import Any


def save_csv(path: str | Path, rows: Sequence[dict[str, Any]]) -> Path:
    """Write benchmark result rows to a UTF-8 CSV file and return its Path."""
    if not rows:
        raise ValueError("Brak danych benchmarku do zapisania w pliku CSV.")

    fieldnames: list[str] = []
    seen: set[str] = set()
    for row in rows:
        for key in row.keys():
            if key not in seen:
                seen.add(key)
                fieldnames.append(key)

    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return out_path


def load_csv(path: str | Path) -> list[dict[str, str]]:
    """Read benchmark result rows from a UTF-8 CSV file."""
    in_path = Path(path)
    with in_path.open("r", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))
