# pebrief

**pebrief** is a Windows CLI for **static Portable Executable (PE) triage**. It combines built-in PE parsing with optional [FLOSS](https://github.com/mandiant/flare-floss), [Detect-It-Easy](https://github.com/horsicq/Detect-It-Easy), and [capa](https://github.com/mandiant/capa) to produce one structured JSON report.

The report is designed for malware analysts, DFIR analysts, and reverse engineers. It can be reviewed manually, integrated into other tools, or provided to an AI chatbot for evidence-based first-pass analysis.

pebrief does not execute the sample as a Windows process and does not run an AI model.

## Features

- **PE metadata:** hashes, headers, sections, imports, exports, resources, version information, TLS, Authenticode, and debug data.
- **Identity analysis:** compares file metadata, export names, and PDB paths.
- **String analysis:** built-in ASCII / UTF-16LE classification and FLOSS extraction of static, stack, tight, and decoded strings.
- **Toolchain detection:** compiler, linker, packer, and protector indicators from multiple sources.
- **Capability analysis:** capa capabilities, ATT&CK, and MBC mappings.
- **Findings:** consolidated, severity-sorted triage hints with supporting details.
- **Full tool JSON:** FLOSS, Detect-It-Easy, and capa results are included complete, not truncated.
- **AI-assisted workflow:** includes instructions for evidence-bound analysis without requiring an AI API.

## How it works

The built-in parser always runs. If FLOSS, DIE, or capa are installed, pebrief runs them automatically as subprocesses against the file on disk. These tools do not execute the sample as a native Windows process.

FLOSS may emulate selected functions using its own CPU emulator to recover additional strings. This is **not sandbox detonation** and does not demonstrate the sample's runtime behavior.

## Requirements

- Windows
- Python 3.10+
- Python packages: `pefile`, `signify`

Optional external tools (installed by `setup`):

| Tool | Version |
|---|---:|
| [FLOSS](https://github.com/mandiant/flare-floss) | 3.2.0 |
| [Detect-It-Easy](https://github.com/horsicq/Detect-It-Easy) | 4.0.0 |
| [capa](https://github.com/mandiant/capa) | 10.0.0 |
| [capa-rules](https://github.com/mandiant/capa-rules) | 10.0.0 |

## Installation

```powershell
python -m pip install -e .
python -m pebrief setup
```

Tools are installed under `%LOCALAPPDATA%\pebrief\tools`. `setup` is the only step that needs network access.

## Usage

Print JSON:

```powershell
python -m pebrief analyze C:\samples\unknown.exe
```

Save JSON to a file:

```powershell
python -m pebrief analyze C:\samples\unknown.exe -o report.json
```

That is the whole workflow. Open `report.json` in an editor, or paste it into a chatbot. The file can be large because FLOSS, DIE, and capa JSON are stored in full.

## JSON report

The report includes PE metadata plus the full JSON from FLOSS (`floss -j`), Detect-It-Easy (`diec -b -j`), and capa (`capa -j -r <capa-rules>`). Those three fields are the tool output as-is. The file also has `findings` and `ai_instructions` for review.

`findings` are triage hints, not a malware verdict.

## Limitations

- No dynamic analysis, debugger, or sandbox detonation.
- FLOSS emulation does not demonstrate actual runtime behavior.
- Packed samples may limit FLOSS and capa results.
- Packer and compiler identification is heuristic.

Static analysis alone cannot establish whether a file is malicious.

## License

MIT. External tools retain their respective licenses.
