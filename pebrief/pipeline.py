from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from pebrief import __version__
from pebrief.findings import collect_findings, snapshot_lines
from pebrief.pe.analyze import analyze_pe
from pebrief.tools.capa import run_capa
from pebrief.tools.die import run_die
from pebrief.tools.floss import run_floss
from pebrief.tools.locator import ToolLocator
from pebrief.tools.runner import ToolResult
from pebrief.util import eprint


ProgressCb = Callable[[str], None]


def analyze_sample(
    sample: Path,
    locator: ToolLocator,
    tools: set[str] | None = None,
    timeout: int = 240,
    emulate_floss: bool = True,
    die_deep: bool = True,
    progress: ProgressCb | None = None,
) -> dict[str, Any]:
    sample = sample.resolve()
    wanted = tools or {"pe", "floss", "die", "capa"}
    log = progress or (lambda message: eprint(message))

    log(f"[+] Reading {sample}")
    data = sample.read_bytes()
    log("[+] Parsing PE")
    pe = analyze_pe(sample, data)

    jobs: dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        if "floss" in wanted:
            floss = locator.floss()
            if floss:
                log(f"[+] Starting FLOSS ({floss})")
                jobs[pool.submit(run_floss, floss, sample, timeout, 5, emulate_floss)] = "floss"
            else:
                log("[!] FLOSS not found — using built-in strings")
        if "die" in wanted:
            diec = locator.diec()
            if diec:
                log(f"[+] Starting Detect-It-Easy ({diec})")
                jobs[pool.submit(run_die, diec, sample, min(timeout, 90), die_deep)] = "die"
            else:
                log("[!] diec.exe not found")
        if "capa" in wanted:
            capa = locator.capa()
            if capa:
                rules = locator.capa_rules()
                log(f"[+] Starting capa ({capa})" + (f" rules={rules}" if rules else " (embedded rules)"))
                jobs[pool.submit(run_capa, capa, sample, timeout, rules)] = "capa"
            else:
                log("[!] capa.exe not found")

        tool_results: dict[str, ToolResult] = {}
        for future in as_completed(jobs):
            name = jobs[future]
            try:
                result = future.result()
            except Exception as exc:
                result = ToolResult(name=name, available=True, error=str(exc))
            tool_results[name] = result
            state = "ok" if result.raw is not None and not result.error else (result.error or "done")
            log(f"[+] {name} finished ({state})")

    tools_payload = {name: result.to_dict() for name, result in tool_results.items()}
    for name in ("floss", "die", "capa"):
        if name in wanted and name not in tools_payload:
            tools_payload[name] = ToolResult(name=name, available=False, error=f"{name} not installed").to_dict()

    findings = collect_findings(pe, tools_payload)
    snapshot = snapshot_lines(pe, tools_payload, findings)
    return {
        "tool": {"name": "pebrief", "version": __version__},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sample_path": str(sample),
        "pe": pe,
        "tools": tools_payload,
        "findings": findings,
        "snapshot": snapshot,
    }


def write_json(bundle: dict[str, Any], path: Path, keep_raw: bool = False) -> dict[str, Path]:
    from pebrief.report.json_out import report_json

    path = path.resolve()
    if path.suffix.lower() == ".json":
        json_path = path
        json_path.parent.mkdir(parents=True, exist_ok=True)
        raw_dir = json_path.parent / "raw"
    else:
        path.mkdir(parents=True, exist_ok=True)
        json_path = path / "report.json"
        raw_dir = path / "raw"

    payload = json.dumps(report_json(bundle), indent=2, ensure_ascii=False, default=str)
    json_path.write_text(payload, encoding="utf-8")
    written = {"json": json_path}
    if keep_raw:
        raw_dir.mkdir(parents=True, exist_ok=True)
        (raw_dir / "pe.json").write_text(
            json.dumps(bundle.get("pe"), indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        for name, tool_payload in (bundle.get("tools") or {}).items():
            raw = tool_payload.get("raw")
            if raw is not None:
                (raw_dir / f"{name}.json").write_text(
                    json.dumps(raw, indent=2, ensure_ascii=False, default=str),
                    encoding="utf-8",
                )
        written["raw"] = raw_dir
    return written
