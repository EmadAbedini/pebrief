from __future__ import annotations

from typing import Any


def collect_findings(pe: dict[str, Any], tools: dict[str, Any]) -> list[dict[str, str]]:
    findings = list(pe.get("anomalies") or [])
    die = (tools.get("die") or {}).get("summary") or {}
    capa = (tools.get("capa") or {}).get("summary") or {}
    floss = (tools.get("floss") or {}).get("summary") or {}

    if die.get("packed"):
        names = ", ".join(die.get("detect_names") or []) or "packer/protector"
        findings.append(
            {
                "severity": "high",
                "title": "Detect-It-Easy reports packing or protection",
                "detail": names,
            }
        )
    die_names = [
        item.get("string") or item.get("name")
        for item in die.get("detects") or []
        if str(item.get("type") or "").lower() in {"compiler", "linker", "tool", "library", "sign tool"}
    ]
    toolchain = list(pe.get("toolchain") or []) + list(floss.get("compiler_strings") or [])
    if die_names or toolchain:
        findings.append(
            {
                "severity": "info",
                "title": "Compiler/linker identification",
                "detail": ", ".join(str(item) for item in (die_names + toolchain) if item)[:500],
            }
        )

    if capa.get("packed_warning"):
        findings.append(
            {
                "severity": "high",
                "title": "capa suspects the sample is packed",
                "detail": "Static capa results may be incomplete. Unpack before deeper analysis.",
            }
        )
    attack = capa.get("attack") or []
    if attack:
        findings.append(
            {
                "severity": "medium",
                "title": "ATT&CK techniques from capa",
                "detail": ", ".join(attack[:12]),
            }
        )
    skip_caps = {"allocate or change rwx memory"}
    interesting_caps = [
        item["name"]
        for item in capa.get("capabilities") or []
        if item["name"].lower() not in skip_caps
        and any(
            key in (item.get("namespace") or "").lower() + " " + item["name"].lower()
            for key in (
                "process injection",
                "persist via",
                "command and control",
                "c2",
                "encrypt",
                "anti-vm",
                "credential",
                "keylog",
                "screenshot",
                "ransom",
                "install service",
            )
        )
    ]
    if interesting_caps:
        findings.append(
            {
                "severity": "high",
                "title": "High-signal capa capabilities",
                "detail": ", ".join(interesting_caps[:10]),
            }
        )

    interesting = floss.get("interesting") or pe.get("fallback_strings", {}).get("interesting") or {}
    for key in ("urls", "ipv4", "registry", "windows_paths"):
        values = interesting.get(key) or []
        if values:
            findings.append(
                {
                    "severity": "medium",
                    "title": f"Interesting {key.replace('_', ' ')}",
                    "detail": ", ".join(values[:8]),
                }
            )
    if floss.get("decoded_and_stack"):
        findings.append(
            {
                "severity": "medium",
                "title": "FLOSS recovered obfuscated strings",
                "detail": f"{len(floss['decoded_and_stack'])} stack/tight/decoded strings",
            }
        )

    sig = pe.get("signature") or {}
    if sig.get("status") == "valid" and sig.get("signer_name"):
        title = "Authenticode signature verifies, but signer certificate is expired"
        if sig.get("signer_expired"):
            findings.append(
                {
                    "severity": "medium",
                    "title": title,
                    "detail": f"{sig.get('signer_name')} not_after={sig.get('not_after')}. Cryptographic check passed; calendar validity did not.",
                }
            )
        else:
            findings.append(
                {
                    "severity": "info",
                    "title": "Valid Authenticode signature",
                    "detail": str(sig.get("signer_name")),
                }
            )
    pdb = (pe.get("debug") or {}).get("pdb_path")
    if pdb:
        findings.append({"severity": "info", "title": "PDB path", "detail": str(pdb)})

    return _dedupe(findings)


def snapshot_lines(pe: dict[str, Any], tools: dict[str, Any], findings: list[dict[str, str]]) -> list[str]:
    headers = pe.get("headers") or {}
    die = (tools.get("die") or {}).get("summary") or {}
    capa = (tools.get("capa") or {}).get("summary") or {}
    overlay = pe.get("overlay") or {}
    lines = [
        f"{headers.get('machine') or 'unknown'} {headers.get('subsystem') or ''} "
        f"{'DLL' if headers.get('is_dll') else 'EXE'}"
        f"{' .NET' if (pe.get('dotnet') or {}).get('present') else ''}".strip(),
        f"Entry point {headers.get('entry_point_rva')} in {headers.get('entry_point_section') or 'unknown section'}",
        f"Imports: {(pe.get('import_summary') or {}).get('function_count', 0)} APIs "
        f"from {(pe.get('import_summary') or {}).get('dll_count', 0)} DLLs",
    ]
    die_labels = [
        item.get("string") or item.get("name")
        for item in die.get("detects") or []
        if str(item.get("type") or "").lower() in {"compiler", "linker", "tool", "library", "sign tool"}
    ]
    if die_labels:
        lines.append("DIE: " + ", ".join(str(item) for item in die_labels[:6] if item))
    if overlay.get("present"):
        lines.append(
            f"Overlay: {overlay.get('size_bytes')} bytes, entropy {overlay.get('entropy')}"
            + (f", looks like {overlay['guessed_type']}" if overlay.get("guessed_type") else "")
        )
    version = pe.get("version_info") or {}
    original = version.get("OriginalFilename")
    if original and pe.get("filename") and original.lower() != str(pe.get("filename")).lower():
        lines.append(f"On-disk name {pe.get('filename')} vs OriginalFilename {original}")
    if capa.get("capability_count"):
        lines.append(f"capa: {capa['capability_count']} capabilities")
    highs = [item["title"] for item in findings if item["severity"] == "high"]
    if highs:
        lines.append("High findings: " + "; ".join(highs[:5]))
    return [line.strip() for line in lines if line.strip()]


def _dedupe(findings: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    for item in sorted(findings, key=lambda row: rank.get(row.get("severity", "info"), 9)):
        key = (item.get("title", ""), item.get("detail", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out
