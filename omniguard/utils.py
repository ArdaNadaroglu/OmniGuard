from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Iterable


UNKNOWN = "Kullanılamıyor"


@dataclass(frozen=True)
class CommandResult:
    ok: bool
    stdout: str = ""
    stderr: str = ""


def format_bytes(value: int | float | None) -> str:
    if value is None:
        return UNKNOWN
    try:
        size = float(value)
    except (TypeError, ValueError):
        return UNKNOWN
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(size) < 1024.0:
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} EB"


def first_non_empty(values: Iterable[str | None], default: str = UNKNOWN) -> str:
    for value in values:
        if value:
            clean = str(value).strip()
            if clean:
                return clean
    return default


def run_command(args: list[str], timeout: int = 5) -> CommandResult:
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CommandResult(False, stderr=str(exc))
    return CommandResult(
        ok=completed.returncode == 0,
        stdout=(completed.stdout or "").strip(),
        stderr=(completed.stderr or "").strip(),
    )


def percent_text(value: float | int | None) -> str:
    if value is None:
        return UNKNOWN
    try:
        return f"{float(value):.1f}%"
    except (TypeError, ValueError):
        return UNKNOWN
