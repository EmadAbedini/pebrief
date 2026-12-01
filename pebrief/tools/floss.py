from __future__ import annotations

from pathlib import Path
from typing import Any

from pebrief.strings_util import classify_strings
from pebrief.tools.runner import ToolResult, run_json_command
from pebrief.util import clip, unique


def run_floss(
    floss: Path,
    sample: Path,
    timeout: int,
    min_length: int = 5,
    emulate: bool = True,
    max_decoded: int = 200,
) -> ToolResult:
    command = [
        str(floss),
        "-q",
        "-j",
        "-n",
        str(min_length),
        "--color",
        "never",
        "--disable-progress",
    ]
    if not emulate:
        command.extend(["--only", "static"])
    command.append(str(sample))
    result = run_json_command("floss", command, timeout=timeout)
    if result.raw is None:
        return result
    result.summary = compact_floss(result.raw, max_decoded=max_decoded)
    return result


def compact_floss(raw: Any, max_decoded: int = 200, max_static_sample: int = 80) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"error": "unexpected FLOSS JSON"}
    meta = raw.get("metadata") or {}
    analysis = raw.get("analysis") or {}
    strings = raw.get("strings") or {}
    static = _string_values(strings.get("static_strings"))
    stack = _string_values(strings.get("stack_strings"))
    tight = _string_values(strings.get("tight_strings"))
    decoded = _string_values(strings.get("decoded_strings"))
    language = _string_values(strings.get("language_strings"))
    obfuscated = unique(stack + tight + decoded)
    interesting_source = unique(obfuscated + language + static)
    return {
        "version": meta.get("version"),
        "language": None if str(meta.get("language") or "").lower() in {"", "unknown", "none"} else meta.get("language"),
        "language_version": meta.get("language_version")
        if str(meta.get("language") or "").lower() not in {"", "unknown", "none"}
        else None,
        "imagebase": hex(meta["imagebase"]) if isinstance(meta.get("imagebase"), int) else meta.get("imagebase"),
        "analysis": {
            "enable_static_strings": analysis.get("enable_static_strings"),
            "enable_stack_strings": analysis.get("enable_stack_strings"),
            "enable_tight_strings": analysis.get("enable_tight_strings"),
            "enable_decoded_strings": analysis.get("enable_decoded_strings"),
            "functions_discovered": (analysis.get("functions") or {}).get("discovered")
            if isinstance(analysis.get("functions"), dict)
            else None,
        },
        "counts": {
            "static": len(static),
            "stack": len(stack),
            "tight": len(tight),
            "decoded": len(decoded),
            "language": len(language),
        },
        "decoded_and_stack": obfuscated[:max_decoded],
        "language_strings": language[:80],
        "compiler_strings": [item for item in static if _compiler_string(item)][:20],
        "static_sample": [item for item in static if _useful_string(item) and not _compiler_string(item)][:max_static_sample],
        "interesting": classify_strings(interesting_source),
    }


def _string_values(items: Any) -> list[str]:
    values: list[str] = []
    if not items:
        return values
    if isinstance(items, dict):
        items = items.get("strings") or items.get("items") or list(items.values())
    if not isinstance(items, list):
        return values
    for item in items:
        if isinstance(item, str):
            text = item
        elif isinstance(item, dict):
            text = item.get("string") or item.get("value") or item.get("decoded_string") or ""
        else:
            text = str(item)
        text = clip(str(text), 400)
        if text:
            values.append(text)
    return unique(values)


def _useful_string(text: str) -> bool:
    if len(text) < 8:
        return False
    if text.startswith(".") or text.startswith("@.") or "This program cannot" in text:
        return False
    letters = sum(ch.isalpha() for ch in text)
    spaces = text.count(" ")
    return letters >= 6 and letters / max(len(text), 1) >= 0.6 and (spaces > 0 or letters >= 10)


def _compiler_string(text: str) -> bool:
    lowered = text.lower()
    return (
        lowered.startswith("gcc:")
        or "built by msys2" in lowered
        or lowered.startswith("mingw-w64 runtime")
        or lowered.startswith("clang version")
        or lowered.startswith("rustc ")
        or "go build" in lowered
    )
