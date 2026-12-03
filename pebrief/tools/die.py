from __future__ import annotations

from pathlib import Path
from typing import Any

from pebrief.tools.runner import ToolResult, run_json_command
from pebrief.util import as_list, unique


def run_die(diec: Path, sample: Path, timeout: int) -> ToolResult:
    command = [str(diec), "-b", "-j", str(sample)]
    result = run_json_command("die", command, timeout=timeout)
    if result.raw is None:
        return result
    result.summary = compact_die(result.raw)
    return result


def compact_die(raw: Any) -> dict[str, Any]:
    payload = raw[0] if isinstance(raw, list) and raw else raw
    if not isinstance(payload, dict):
        return {"error": "unexpected DIE JSON", "raw_type": type(raw).__name__}

    detects: list[dict[str, Any]] = []
    filetype = payload.get("filetype") or payload.get("file")
    arch = payload.get("arch") or payload.get("architecture")
    endianness = payload.get("endianess") or payload.get("endianness")
    mode = payload.get("mode")
    kind = payload.get("type")

    records = payload.get("detects") or payload.get("detect") or []
    if isinstance(payload.get("values"), list) and not records:
        records = [payload]

    for item in as_list(records):
        if isinstance(item, str):
            detects.append({"string": item})
            continue
        if not isinstance(item, dict):
            continue
        if "values" in item or (item.get("filetype") and "type" not in item):
            filetype = filetype or item.get("filetype")
            for value in as_list(item.get("values")):
                if isinstance(value, dict):
                    detects.append(_detect_entry(value))
            continue
        detects.append(_detect_entry(item))

    types = unique([d.get("type") for d in detects if d.get("type")])
    names = unique([d.get("name") or d.get("string") for d in detects if d.get("name") or d.get("string")])
    return {
        "filetype": filetype,
        "arch": arch,
        "endianness": endianness,
        "mode": mode,
        "type": kind,
        "detects": detects,
        "detect_types": types,
        "detect_names": names,
        "packed": any(
            str(item.get("type") or "").lower() in {"packer", "protector", "installer"}
            or "pack" in str(item.get("name") or "").lower()
            or "upx" in str(item.get("string") or "").lower()
            for item in detects
        ),
    }


def _detect_entry(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": item.get("type") or item.get("typefile"),
        "name": item.get("name"),
        "version": item.get("version"),
        "options": item.get("options") or item.get("info"),
        "string": item.get("string") or item.get("result"),
    }
