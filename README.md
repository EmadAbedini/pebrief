# pebrief

Windows CLI for **static PE triage**. It parses a PE file, runs FLOSS, Detect-It-Easy, and capa when they are available, and prints compact JSON meant to be pasted into an AI chatbot for analysis.

There is no GUI. Samples are never executed.

Inspired by [pestats](https://github.com/as0ni/pestats), pebrief keeps the same core JSON shape and adds identity, toolchain, DIE/FLOSS/capa summaries, and ranked findings.

## What it extracts

| Source | Output |
| --- | --- |
| Built-in parser (`pefile` + `signify`) | Hashes, imphash, headers, Rich header, sections and entropy, IAT / delay-load / exports, version info, resources, manifest, PDB, TLS callbacks, overlay (excluding Authenticode), Authenticode signature, anomalies, grouped suspicious APIs |
| [FLOSS](https://github.com/mandiant/flare-floss) | Static strings plus stack / tight / decoded strings |
| [Detect-It-Easy](https://github.com/horsicq/Detect-It-Easy) (`diec`) | Compiler, linker, packer, protector, entropy |
| [capa](https://github.com/mandiant/capa) + [capa-rules](https://github.com/mandiant/capa-rules) | Capabilities, ATT&CK, MBC |

Stdout is pestats-shaped JSON (filename, hashes, headers, sections, imports, exports, version_info, overlay, tls, signature) plus extra triage fields. FLOSS, DIE, and capa are included as summaries, not as multi-megabyte raw dumps.

## Requirements

- Windows
- Python 3.10+
- Optional external tools: FLOSS v3.2.0, capa v10.0.0, capa-rules v10.0.0, DIE-engine 4.0.0 (`diec`)

The parser still runs if the external tools are missing.

## Install

```powershell
python -m pip install -e .
python -m pebrief setup
python -m pebrief doctor
```

`setup` downloads the pinned tool releases into `%LOCALAPPDATA%\pebrief\tools`.

If you already have the binaries:

```powershell
python -m pebrief doctor --tools-dir D:\tools
python -m pebrief analyze sample.exe --floss D:\tools\floss.exe --capa D:\tools\capa.exe --diec D:\tools\diec.exe --capa-rules D:\tools\capa-rules
```

Environment overrides:

- `PEBRIEF_TOOLS_DIR`
- `PEBRIEF_CAPA_RULES`

Optional standalone exe (does not bundle FLOSS/capa/DIE):

```powershell
.\scripts\build-exe.ps1
.\dist\pebrief.exe setup
```

## Usage

```powershell
python -m pebrief analyze C:\samples\unknown.exe
python -m pebrief C:\samples\unknown.exe -o report.json
python -m pebrief analyze unknown.exe --fast
python -m pebrief analyze unknown.exe --no-floss --no-capa
python -m pebrief analyze unknown.exe --clipboard
python -m pebrief analyze unknown.exe -o out --raw
```

`analyze` is implied if the first argument is a file path.

| Flag | Effect |
| --- | --- |
| `-o` | Write JSON to a file, or `report.json` inside a directory |
| `--clipboard` | Copy JSON to the Windows clipboard |
| `--fast` | Skip FLOSS emulation and use a shorter timeout |
| `--no-emulate` | FLOSS static strings only |
| `--raw` | Also write raw tool JSON next to `-o` |
| `--timeout` | Per-tool timeout in seconds (default 240) |

## JSON fields

Core pestats keys: `filename`, `file_size_bytes`, `hashes`, `headers`, `sections`, `imports`, `exports`, `version_info`, `overlay`, `tls`, `signature`.

Extra triage keys: `identity`, `imphash`, `delay_imports`, `bound_imports`, `dotnet`, `toolchain`, `import_summary`, `suspicious_apis`, `resources`, `debug`, `rich_header`, `packer_hints`, `snapshot`, `findings`, `die`, `floss`, `capa`, `tool_status`, `ai_instructions`.

Paste the JSON into a chatbot as-is. `ai_instructions` already tells the model to stay on the evidence, avoid inventing IOCs, and treat certificate URLs / MinGW TLS / relocation `VirtualProtect` as non-malicious by themselves.

## Layout

```
pebrief/
  cli.py            entry point
  pipeline.py       PE parse + parallel tool runs
  findings.py       ranked findings
  pe/analyze.py     PE parser
  pe/catalog.py     API / packer catalogs
  tools/            FLOSS, DIE, capa wrappers and setup
  report/json_out.py
tests/
scripts/build-exe.ps1
```

External tools are subprocesses. They are not imported as Python libraries.

## Limitations

- Packed samples can starve capa and FLOSS; the JSON flags that case.
- There is no dynamic analysis or sandboxing.
- Analyze only files you are authorized to inspect.

## License

MIT. FLOSS, capa, capa-rules, and Detect-It-Easy remain under their own licenses.
