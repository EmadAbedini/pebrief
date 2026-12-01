from __future__ import annotations

import io
import json
import shutil
import ssl
import subprocess
import zipfile
from pathlib import Path
from urllib.request import Request, urlopen

from pebrief.paths import default_rules_dir, default_tools_dir
from pebrief.tools.locator import ToolLocator
from pebrief.util import eprint

FLOSS_URL = "https://github.com/mandiant/flare-floss/releases/download/v3.2.0/floss-v3.2.0-windows.zip"
CAPA_URL = "https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-windows.zip"
CAPA_RULES_URL = "https://github.com/mandiant/capa-rules/archive/refs/tags/v10.0.0.zip"
DIE_URL = "https://github.com/horsicq/DIE-engine/releases/download/4.0.0/die_win64_4.0.0.zip"

UA = "pebrief/1.0"


def setup_tools(tools_dir: Path | None = None, force: bool = False) -> Path:
    target = tools_dir or default_tools_dir()
    target.mkdir(parents=True, exist_ok=True)
    downloads = [
        ("FLOSS", FLOSS_URL, target / "floss"),
        ("capa", CAPA_URL, target / "capa"),
        ("Detect-It-Easy", DIE_URL, target / "die"),
        ("capa-rules", CAPA_RULES_URL, default_rules_dir() if tools_dir is None else target / "capa-rules"),
    ]
    for name, url, dest in downloads:
        exe_hint = {
            "FLOSS": "floss.exe",
            "capa": "capa.exe",
            "Detect-It-Easy": "diec.exe",
            "capa-rules": None,
        }[name]
        if not force and dest.exists() and (exe_hint is None or any(dest.rglob(exe_hint))):
            eprint(f"[=] {name} already present at {dest}")
            continue
        eprint(f"[+] Downloading {name}...")
        archive = _download(url)
        eprint(f"[+] Extracting {name} -> {dest}")
        _extract_zip(archive, dest)
    _write_manifest(target)
    return target


def doctor(locator: ToolLocator) -> int:
    rows = locator.status()
    width = max(len(row.name) for row in rows)
    missing = 0
    for row in rows:
        mark = "OK" if row.found else "MISSING"
        if not row.found:
            missing += 1
        eprint(f"  {row.name.ljust(width)}  {mark:7}  {row.detail}")
        if row.found and row.name != "capa-rules":
            version = _try_version(row.path)
            if version:
                eprint(f"  {' ' * width}  version  {version}")
    return 1 if missing else 0


def _download(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": UA})
    context = ssl.create_default_context()
    with urlopen(request, context=context, timeout=120) as response:
        total = response.headers.get("Content-Length")
        chunks = []
        read = 0
        while True:
            chunk = response.read(1024 * 256)
            if not chunk:
                break
            chunks.append(chunk)
            read += len(chunk)
            if total:
                eprint(f"    {read / int(total):6.1%} ({read // (1024 * 1024)} MiB)", end="\r")
        if total:
            eprint("")
        return b"".join(chunks)


def _extract_zip(blob: bytes, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        names = archive.namelist()
        root_prefix = _common_root(names)
        for info in archive.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if root_prefix and name.startswith(root_prefix):
                name = name[len(root_prefix) :]
            if not name or name.endswith("/"):
                continue
            out = dest / Path(name)
            out.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, out.open("wb") as dst:
                shutil.copyfileobj(src, dst)


def _common_root(names: list[str]) -> str:
    cleaned = [name.replace("\\", "/") for name in names if name and name != "/"]
    if not cleaned:
        return ""
    first = cleaned[0].split("/")[0] + "/"
    if all(name.startswith(first) or name.rstrip("/") == first.rstrip("/") for name in cleaned):
        return first
    return ""


def _write_manifest(tools_dir: Path) -> None:
    payload = {
        "floss": FLOSS_URL,
        "capa": CAPA_URL,
        "capa_rules": CAPA_RULES_URL,
        "die": DIE_URL,
    }
    (tools_dir / "manifest.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _try_version(path: Path | None) -> str | None:
    if path is None:
        return None
    for args in ([str(path), "--version"], [str(path), "-v"]):
        try:
            completed = subprocess.run(
                args,
                capture_output=True,
                timeout=15,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except Exception:
            continue
        text = (completed.stdout or completed.stderr or "").strip()
        if text:
            return text.splitlines()[0][:200]
    return None
