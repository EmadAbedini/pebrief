from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pebrief.util import eprint, is_windows


CREATE_NO_WINDOW = 0x08000000 if is_windows() else 0


@dataclass
class ToolResult:
    name: str
    available: bool
    command: list[str] = field(default_factory=list)
    returncode: int | None = None
    duration_ms: int = 0
    timed_out: bool = False
    error: str | None = None
    stdout: str = ""
    stderr: str = ""
    raw: Any = None
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "command": self.command,
            "returncode": self.returncode,
            "duration_ms": self.duration_ms,
            "timed_out": self.timed_out,
            "error": self.error,
            "summary": self.summary,
            "raw": self.raw,
        }


def run_json_command(
    name: str,
    command: list[str],
    timeout: int,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> ToolResult:
    result = ToolResult(name=name, available=True, command=command)
    started = time.perf_counter()
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    merged_env.setdefault("PYTHONUTF8", "1")
    merged_env.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=merged_env,
            creationflags=CREATE_NO_WINDOW,
        )
        result.returncode = completed.returncode
        result.stdout = completed.stdout.decode("utf-8", errors="replace")
        result.stderr = completed.stderr.decode("utf-8", errors="replace")
        if completed.returncode != 0 and not result.stdout.strip():
            result.error = (result.stderr or f"{name} exited with {completed.returncode}").strip()[:2000]
        else:
            payload = _extract_json(result.stdout)
            if payload is None:
                result.error = f"{name} did not emit JSON. stderr: {result.stderr.strip()[:1500]}"
            else:
                result.raw = payload
    except FileNotFoundError:
        result.available = False
        result.error = f"{command[0]} not found"
    except subprocess.TimeoutExpired:
        result.timed_out = True
        result.error = f"{name} timed out after {timeout}s"
        eprint(f"[!] {result.error}")
    except Exception as exc:
        result.error = str(exc)
    result.duration_ms = int((time.perf_counter() - started) * 1000)
    return result


def _extract_json(text: str) -> Any | None:
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    for opener, closer in (("{", "}"), ("[", "]")):
        start = text.find(opener)
        end = text.rfind(closer)
        if start >= 0 and end > start:
            snippet = text[start : end + 1]
            try:
                return json.loads(snippet)
            except json.JSONDecodeError:
                continue
    return None
