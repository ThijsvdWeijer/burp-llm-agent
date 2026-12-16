"""Skill files the web UI offers: every markdown file in config.SKILLS_DIR.

A task says what to do; a skill is extra reference material on how, added to the conversation
before the task prompt (Agent.load_skill, as the CLI does for a task's `skill` field).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import config


@dataclass(frozen=True)
class Skill:
	id: str  # file name without .md
	title: str  # the first "# " heading, else the id
	file: str
	text: str

	@property
	def sha256(self) -> str:
		return hashlib.sha256(self.text.encode("utf-8")).hexdigest()

	def metadata(self) -> dict[str, str]:
		"""What a run log records: the hash shows whether two runs used the same version."""
		return {"name": self.id, "file": self.file, "sha256": self.sha256}


def load() -> dict[str, Skill]:
	"""Skills by id; unreadable or empty files are left out."""
	skills: dict[str, Skill] = {}
	for path in sorted(Path(config.SKILLS_DIR).glob("*.md")):
		try:
			text = path.read_text(encoding="utf-8")
		except (OSError, UnicodeDecodeError):
			continue
		if not text.strip():
			continue
		title = next((line[2:].strip() for line in text.splitlines() if line.startswith("# ")), path.stem)
		file = str(path.relative_to(config.ROOT)) if path.is_relative_to(config.ROOT) else str(path)
		skills[path.stem] = Skill(path.stem, title, file, text)
	return skills
