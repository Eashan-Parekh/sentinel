"""Locations, defaults and user-adjustable settings."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, fields
from pathlib import Path

APP_NAME = "Sentinel"
DATA_DIR_ENV = "SENTINEL_DATA_DIR"
DATABASE_NAME = "sentinel.db"

# Editor swap files, partial downloads and Finder metadata. Anything matched here
# is invisible to Sentinel, so the list is deliberately short and user-editable.
DEFAULT_IGNORE_PATTERNS: tuple[str, ...] = (
    ".DS_Store",
    "._*",
    "*.swp",
    "*.swx",
    "*~",
    "~$*",
    ".#*",
    "*.tmp",
    "*.crdownload",
    "*.part",
    "*.sb-????????-??????",
)


def data_dir() -> Path:
    override = os.environ.get(DATA_DIR_ENV)
    if override:
        return Path(override).expanduser().resolve()
    return Path.home() / "Library" / "Application Support" / APP_NAME


@dataclass
class Settings:
    realtime_monitoring: bool = True
    scan_on_startup: bool = True
    settle_seconds: float = 1.5
    reuse_unchanged_hashes: bool = False
    max_files: int = 20_000
    max_total_gb: float = 10.0
    activity_row_limit: int = 2_000
    ignore_patterns: tuple[str, ...] = DEFAULT_IGNORE_PATTERNS

    LIMITS = {
        "settle_seconds": (0.2, 30.0),
        "max_files": (100, 500_000),
        "max_total_gb": (0.1, 2_000.0),
        "activity_row_limit": (100, 20_000),
    }

    @property
    def max_total_bytes(self) -> int:
        return int(self.max_total_gb * 1024**3)

    def clamped(self) -> "Settings":
        values = asdict(self)
        for name, (low, high) in self.LIMITS.items():
            values[name] = type(values[name])(min(max(values[name], low), high))
        values["ignore_patterns"] = tuple(
            p.strip() for p in values["ignore_patterns"] if p.strip()
        )
        return Settings(**values)

    @classmethod
    def from_mapping(cls, stored: dict) -> "Settings":
        """Build settings from stored values, falling back to defaults if invalid."""
        settings = cls()
        for field in fields(cls):
            if field.name not in stored:
                continue
            value = stored[field.name]
            default = getattr(settings, field.name)
            try:
                if isinstance(default, bool):
                    if not isinstance(value, bool):
                        continue
                elif isinstance(default, tuple):
                    if not isinstance(value, (list, tuple)):
                        continue
                    value = tuple(str(item) for item in value)
                else:
                    value = type(default)(value)
            except (TypeError, ValueError):
                continue
            setattr(settings, field.name, value)
        return settings.clamped()
