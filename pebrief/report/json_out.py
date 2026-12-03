from __future__ import annotations

from pathlib import Path
from typing import Any


AI_INSTRUCTIONS = (
    "Static PE triage JSON for an AI analyst. Use only this evidence. "
    "Do not invent IOCs or malware family names. "
    "Certificate URLs, MinGW TLS callbacks, and VirtualProtect used for relocations "
    "are not by themselves malicious. "
    "If packed, say static results may be incomplete. "
    "Return: verdict with confidence, likely role, key evidence, ATT&CK, IOC candidates "
    "(strong vs weak), gaps, and lab next steps. Defensive analysis only."
)


def report_json(bundle: dict[str, Any]) -> dict[str, Any]:
    """Pestats-shaped JSON plus extra triage fields."""
    pe = bundle.get("pe") or {}
    tools = bundle.get("tools") or {}
    resources = pe.get("resources") or {}
    floss = (tools.get("floss") or {}).get("raw")
    die = (tools.get("die") or {}).get("raw")
    capa = (tools.get("capa") or {}).get("raw")
    floss_summary = (tools.get("floss") or {}).get("summary")
    die_summary = (tools.get("die") or {}).get("summary")
    return {
        "filename": pe.get("filename"),
        "file_size_bytes": pe.get("file_size_bytes"),
        "hashes": pe.get("hashes") or {},
        "identity": _identity(pe),
        "headers": pe.get("headers") or {},
        "sections": pe.get("sections") or [],
        "imports": pe.get("imports") or {},
        "exports": pe.get("exports") or [],
        "version_info": pe.get("version_info") or {},
        "overlay": pe.get("overlay") or {"present": False},
        "tls": pe.get("tls") or {"present": False, "callback_count": 0, "callbacks": []},
        "signature": pe.get("signature") or {"present": False, "status": "not_signed"},
        "imphash": pe.get("imphash"),
        "delay_imports": pe.get("delay_imports") or {},
        "bound_imports": pe.get("bound_imports") or [],
        "export_module": pe.get("export_module"),
        "dotnet": pe.get("dotnet"),
        "toolchain": _toolchain(pe, floss_summary, die_summary),
        "import_summary": pe.get("import_summary"),
        "suspicious_apis": pe.get("suspicious_apis") or {},
        "resources": {
            "types": resources.get("types"),
            "counts": resources.get("counts"),
            "icon_present": resources.get("icon_present"),
            "manifest": _clip_manifest(resources.get("manifest")),
        },
        "debug": pe.get("debug"),
        "rich_header": pe.get("rich_header"),
        "packer_hints": pe.get("packer_hints") or [],
        "snapshot": bundle.get("snapshot") or [],
        "findings": bundle.get("findings") or [],
        "die": die,
        "floss": floss,
        "capa": capa,
        "tool_status": {
            name: {
                "available": payload.get("available"),
                "error": payload.get("error"),
                "timed_out": payload.get("timed_out"),
                "duration_ms": payload.get("duration_ms"),
                "returncode": payload.get("returncode"),
            }
            for name, payload in tools.items()
        },
        "ai_instructions": AI_INSTRUCTIONS,
    }


def _identity(pe: dict[str, Any]) -> dict[str, Any]:
    version = pe.get("version_info") or {}
    pdb = (pe.get("debug") or {}).get("pdb_path")
    pdb_file = Path(str(pdb)).name if pdb else None
    identity = {
        "on_disk_name": pe.get("filename"),
        "original_filename": version.get("OriginalFilename"),
        "internal_name": version.get("InternalName"),
        "product_name": version.get("ProductName"),
        "file_description": version.get("FileDescription"),
        "company": version.get("CompanyName"),
        "export_module": pe.get("export_module"),
        "pdb_file": pdb_file,
    }
    stems = {
        Path(str(name)).stem.lower()
        for name in (
            identity["on_disk_name"],
            identity["original_filename"],
            identity["export_module"],
            identity["pdb_file"],
        )
        if name
    }
    identity["names_agree"] = len(stems) <= 1
    identity["distinct_stems"] = sorted(stems)
    return identity


def _toolchain(pe: dict[str, Any], floss: dict[str, Any] | None, die: dict[str, Any] | None) -> list[str]:
    items = list(pe.get("toolchain") or [])
    if floss:
        items.extend(floss.get("compiler_strings") or [])
    if die:
        for detect in die.get("detects") or []:
            kind = str(detect.get("type") or "").lower()
            if kind in {"compiler", "linker", "tool"} and detect.get("string"):
                items.append(detect["string"])
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        text = str(item).strip()
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out


def _clip_manifest(text: str | None) -> str | None:
    if not text:
        return None
    return text if len(text) <= 4000 else text[:4000] + "\n<!-- truncated -->"
