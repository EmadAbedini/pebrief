from __future__ import annotations

from pathlib import Path
from typing import Any

from pebrief.tools.runner import ToolResult, run_json_command
from pebrief.util import as_list, unique


def run_capa(
    capa: Path,
    sample: Path,
    timeout: int,
    rules: Path | None = None,
) -> ToolResult:
    command = [str(capa), "-q", "-j", "--color", "never"]
    if rules is not None:
        command.extend(["-r", str(rules)])
    command.extend(["--", str(sample)])
    result = run_json_command("capa", command, timeout=timeout)
    if result.raw is None:
        return result
    result.summary = compact_capa(result.raw)
    return result


def compact_capa(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"error": "unexpected capa JSON"}
    meta = raw.get("meta") or {}
    analysis = meta.get("analysis") or {}
    sample = meta.get("sample") or {}
    rules = raw.get("rules") or {}
    capabilities = []
    attack: list[str] = []
    mbc: list[str] = []
    namespaces: dict[str, list[str]] = {}
    packed = False
    for name, body in rules.items():
        if not isinstance(body, dict):
            continue
        meta_rule = body.get("meta") or {}
        if meta_rule.get("lib") or meta_rule.get("capa/lib"):
            continue
        namespace = meta_rule.get("namespace") or ""
        rule_name = meta_rule.get("name") or name
        lowered = f"{namespace} {rule_name}".lower()
        if "internal" in lowered and "pack" in lowered:
            packed = True
            continue
        if namespace.startswith("internal") or rule_name.startswith("(internal)"):
            if "pack" in lowered:
                packed = True
            continue
        matches = body.get("matches") or []
        match_count = len(matches) if isinstance(matches, (list, tuple, dict)) else 0
        attack_items = _flatten_framework(meta_rule.get("attack") or meta_rule.get("att&ck"))
        mbc_items = _flatten_framework(meta_rule.get("mbc"))
        attack.extend(attack_items)
        mbc.extend(mbc_items)
        namespaces.setdefault(namespace or "uncategorized", []).append(rule_name)
        capabilities.append(
            {
                "name": rule_name,
                "namespace": namespace or None,
                "scope": meta_rule.get("scope") or (meta_rule.get("scopes") or {}).get("static"),
                "attack": attack_items,
                "mbc": mbc_items,
                "match_count": match_count,
            }
        )
    capabilities.sort(key=lambda item: (item.get("namespace") or "", item["name"]))
    return {
        "version": meta.get("version"),
        "flavor": analysis.get("flavor") or meta.get("flavor"),
        "backend": analysis.get("extractor") or analysis.get("backend"),
        "os": (analysis.get("os") or sample.get("os")),
        "arch": analysis.get("arch") or sample.get("arch"),
        "format": analysis.get("format") or sample.get("format"),
        "packed_warning": packed or bool(analysis.get("feature_counts") and not capabilities),
        "capability_count": len(capabilities),
        "capabilities": capabilities,
        "namespaces": {key: sorted(unique(value)) for key, value in sorted(namespaces.items())},
        "attack": unique(sorted(attack)),
        "mbc": unique(sorted(mbc)),
    }


def _flatten_framework(value: Any) -> list[str]:
    items = []
    for entry in as_list(value):
        if isinstance(entry, str):
            items.append(entry)
        elif isinstance(entry, dict):
            parts = [
                entry.get("id"),
                entry.get("technique"),
                entry.get("tactic"),
                entry.get("objective"),
                entry.get("behavior"),
                entry.get("part"),
            ]
            label = " / ".join(str(part) for part in parts if part)
            if label:
                items.append(label)
            elif entry.get("parts"):
                items.append("::".join(str(p) for p in as_list(entry.get("parts"))))
        elif isinstance(entry, (list, tuple)):
            items.append("::".join(str(part) for part in entry if part))
    return unique(items)
