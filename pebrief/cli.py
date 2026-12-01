from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pebrief import __version__
from pebrief.paths import default_tools_dir
from pebrief.pipeline import analyze_sample, write_json
from pebrief.report.json_out import report_json
from pebrief.tools.locator import ToolLocator
from pebrief.tools.setup import doctor, setup_tools
from pebrief.util import eprint, is_windows


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in {"analyze", "setup", "doctor", "-h", "--help", "--version"}:
        argv = ["analyze", *argv]
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func") or not getattr(args, "command", None):
        parser.print_help()
        return 1
    try:
        return args.func(args)
    except KeyboardInterrupt:
        eprint("Interrupted")
        return 130
    except Exception as exc:
        eprint(f"error: {exc}")
        return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pebrief",
        description="Static PE triage CLI. Prints pestats-style JSON for AI / tooling.",
    )
    parser.add_argument("--version", action="version", version=f"pebrief {__version__}")
    sub = parser.add_subparsers(dest="command")

    analyze = sub.add_parser("analyze", help="Analyze a PE file and print JSON")
    analyze.add_argument("sample", type=Path, help="Path to the PE file")
    analyze.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Write JSON to this file (or report.json inside a directory)",
    )
    analyze.add_argument("--clipboard", action="store_true", help="Copy the JSON to the Windows clipboard")
    analyze.add_argument("--timeout", type=int, default=240, help="Per-tool timeout in seconds")
    analyze.add_argument("--tools-dir", type=Path, help="Directory that contains floss/capa/diec")
    analyze.add_argument("--floss", type=Path, help="Path to floss.exe")
    analyze.add_argument("--diec", type=Path, help="Path to diec.exe")
    analyze.add_argument("--capa", type=Path, help="Path to capa.exe")
    analyze.add_argument("--capa-rules", type=Path, help="Path to capa-rules directory")
    analyze.add_argument("--no-floss", action="store_true", help="Skip FLOSS")
    analyze.add_argument("--no-die", action="store_true", help="Skip Detect-It-Easy")
    analyze.add_argument("--no-capa", action="store_true", help="Skip capa")
    analyze.add_argument("--no-emulate", action="store_true", help="FLOSS static strings only (faster)")
    analyze.add_argument("--fast", action="store_true", help="Skip FLOSS emulation and use a shorter timeout")
    analyze.add_argument("--raw", action="store_true", help="Also write raw tool JSON next to -o")
    analyze.set_defaults(func=cmd_analyze)

    setup = sub.add_parser("setup", help="Download FLOSS, capa, capa-rules, and Detect-It-Easy")
    setup.add_argument("--tools-dir", type=Path, default=None, help="Install tools here instead of %%LOCALAPPDATA%%\\pebrief\\tools")
    setup.add_argument("--force", action="store_true", help="Re-download even if tools already exist")
    setup.set_defaults(func=cmd_setup)

    doc = sub.add_parser("doctor", help="Check that Python deps and external tools are available")
    doc.add_argument("--tools-dir", type=Path, help="Directory that contains floss/capa/diec")
    doc.add_argument("--floss", type=Path, help="Path to floss.exe")
    doc.add_argument("--diec", type=Path, help="Path to diec.exe")
    doc.add_argument("--capa", type=Path, help="Path to capa.exe")
    doc.add_argument("--capa-rules", type=Path, help="Path to capa-rules directory")
    doc.set_defaults(func=cmd_doctor)

    return parser


def cmd_analyze(args: argparse.Namespace) -> int:
    sample: Path = args.sample
    if not sample.is_file():
        eprint(f"error: file not found: {sample}")
        return 2

    locator = _locator(args)
    wanted = {"pe"}
    if not args.no_floss:
        wanted.add("floss")
    if not args.no_die:
        wanted.add("die")
    if not args.no_capa:
        wanted.add("capa")
    timeout = 90 if args.fast else args.timeout
    emulate = not (args.no_emulate or args.fast)

    bundle = analyze_sample(
        sample=sample,
        locator=locator,
        tools=wanted,
        timeout=timeout,
        emulate_floss=emulate,
    )
    payload = report_json(bundle)
    text = json.dumps(payload, indent=2, ensure_ascii=False, default=str)

    if args.output:
        written = write_json(bundle, args.output, keep_raw=args.raw)
        eprint(f"[+] JSON: {written['json']}")
        if args.raw:
            eprint(f"[+] Raw:  {written.get('raw')}")
    else:
        print(text)

    if args.clipboard:
        _copy_clipboard(text)
        eprint("[+] Copied JSON to clipboard")
    return 0


def cmd_setup(args: argparse.Namespace) -> int:
    target = setup_tools(args.tools_dir, force=args.force)
    eprint(f"[+] Tools installed under {target}")
    locator = ToolLocator(tools_dir=args.tools_dir or default_tools_dir())
    return doctor(locator)


def cmd_doctor(args: argparse.Namespace) -> int:
    eprint("pebrief doctor")
    try:
        import pefile  # noqa: F401

        eprint("  pefile       OK")
    except ImportError:
        eprint("  pefile       MISSING  pip install pefile")
    try:
        import signify  # noqa: F401

        eprint("  signify      OK")
    except ImportError:
        eprint("  signify      MISSING  pip install signify")
    locator = _locator(args)
    return doctor(locator)


def _locator(args: argparse.Namespace) -> ToolLocator:
    return ToolLocator(
        tools_dir=getattr(args, "tools_dir", None),
        floss=getattr(args, "floss", None),
        diec=getattr(args, "diec", None),
        capa=getattr(args, "capa", None),
        capa_rules=getattr(args, "capa_rules", None),
    )


def _copy_clipboard(text: str) -> None:
    if is_windows():
        import subprocess

        completed = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Set-Clipboard -Value $input"],
            input=text,
            text=True,
            encoding="utf-8",
            check=False,
        )
        if completed.returncode != 0:
            subprocess.run("clip", input=text.encode("utf-16le"), check=False)
        return
    try:
        import subprocess

        subprocess.run(["xclip", "-selection", "clipboard"], input=text.encode("utf-8"), check=False)
    except Exception as exc:
        raise RuntimeError(f"clipboard copy failed: {exc}") from exc


if __name__ == "__main__":
    raise SystemExit(main())
