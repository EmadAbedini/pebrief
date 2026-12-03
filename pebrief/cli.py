from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pebrief import __version__
from pebrief.pipeline import analyze_sample, write_json
from pebrief.report.json_out import report_json
from pebrief.tools.locator import ToolLocator
from pebrief.tools.setup import doctor, setup_tools
from pebrief.util import eprint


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
        description="Analyze a Windows PE file and write compact JSON.",
    )
    parser.add_argument("--version", action="version", version=f"pebrief {__version__}")
    sub = parser.add_subparsers(dest="command")

    analyze = sub.add_parser("analyze", help="Analyze a PE file and print JSON")
    analyze.add_argument("sample", type=Path, help="Path to the PE file")
    analyze.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Save JSON to this file",
    )
    analyze.set_defaults(func=cmd_analyze)

    setup = sub.add_parser("setup", help="Download FLOSS, capa, capa-rules, and Detect-It-Easy")
    setup.set_defaults(func=cmd_setup)

    doc = sub.add_parser("doctor", help="Check that Python deps and external tools are available")
    doc.set_defaults(func=cmd_doctor)

    return parser


def cmd_analyze(args: argparse.Namespace) -> int:
    sample: Path = args.sample
    if not sample.is_file():
        eprint(f"error: file not found: {sample}")
        return 2

    bundle = analyze_sample(sample=sample, locator=ToolLocator())
    payload = report_json(bundle)
    text = json.dumps(payload, indent=2, ensure_ascii=False, default=str)

    if args.output:
        written = write_json(bundle, args.output)
        eprint(f"[+] JSON: {written['json']}")
    else:
        print(text)
    return 0


def cmd_setup(_args: argparse.Namespace) -> int:
    target = setup_tools()
    eprint(f"[+] Tools installed under {target}")
    return doctor(ToolLocator())


def cmd_doctor(_args: argparse.Namespace) -> int:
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
    return doctor(ToolLocator())


if __name__ == "__main__":
    raise SystemExit(main())
