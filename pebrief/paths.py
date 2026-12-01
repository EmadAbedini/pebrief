from __future__ import annotations

import os
import sys
from pathlib import Path

from pebrief.util import env_path


APP_NAME = "pebrief"


def app_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / APP_NAME
    return Path.home() / f".{APP_NAME}"


def default_tools_dir() -> Path:
    override = env_path("PEBRIEF_TOOLS_DIR")
    if override:
        return override
    return app_dir() / "tools"


def default_rules_dir() -> Path:
    override = env_path("PEBRIEF_CAPA_RULES")
    if override:
        return override
    return default_tools_dir() / "capa-rules"


def install_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def candidate_tool_dirs() -> list[Path]:
    dirs = [
        default_tools_dir(),
        Path.cwd() / "tools",
        install_root() / "tools",
        Path(__file__).resolve().parent.parent / "tools",
    ]
    seen: set[Path] = set()
    out: list[Path] = []
    for item in dirs:
        resolved = item.resolve() if item.exists() else item
        if resolved in seen:
            continue
        seen.add(resolved)
        out.append(item)
    return out
