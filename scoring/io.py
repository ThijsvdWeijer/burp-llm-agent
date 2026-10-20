"""Small CSV read/write helpers shared by scoring/prepare.py and scoring/finalize.py."""

from __future__ import annotations

import csv
from pathlib import Path


def write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, object]]) -> None:
	path.parent.mkdir(parents=True, exist_ok=True)
	with path.open("w", newline="", encoding="utf-8") as handle:
		writer = csv.DictWriter(handle, fieldnames=fieldnames)
		writer.writeheader()
		writer.writerows(rows)


def read_csv(path: Path) -> list[dict[str, str]]:
	if not path.exists():
		return []
	with path.open(newline="", encoding="utf-8") as handle:
		return list(csv.DictReader(handle))
