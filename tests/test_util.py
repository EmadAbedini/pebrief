from pebrief.report.json_out import report_json
from pebrief.pe.catalog import classify_imports
from pebrief.strings_util import classify_strings
from pebrief.tools.die import compact_die
from pebrief.util import shannon_entropy


def test_entropy_empty_and_constant():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 32) == 0.0
    assert shannon_entropy(bytes(range(256))) > 7.9


def test_classify_strings_extracts_iocs():
    values = [
        "https://evil.example/c2",
        "http://crl.sectigo.com/foo.crl0{",
        "10.1.2.3",
        "5.1.0.0",
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "C:\\Users\\Public\\payload.exe",
        "Mozilla/5.0",
        "CreateRemoteThread",
    ]
    classified = classify_strings(values)
    assert "https://evil.example/c2" in classified["urls"]
    assert "http://crl.sectigo.com/foo.crl" in classified.get("certificate_urls", [])
    assert not any("sectigo" in url for url in classified.get("urls", []))
    assert "10.1.2.3" in classified["ipv4"]
    assert "5.1.0.0" not in classified.get("ipv4", [])
    assert classified["windows_paths"]
    assert classified["registry"]
    assert classified["user_agents"]
    assert classified["keywords"]


def test_classify_imports_groups_injection():
    imports = {
        "KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "Sleep"],
        "ntdll.dll": ["NtQueryInformationProcess"],
    }
    grouped = classify_imports(imports)
    assert "process_injection" in grouped
    assert "anti_debug" in grouped
    assert any("VirtualAllocEx" in item for item in grouped["process_injection"])


def test_compact_die_v4_schema():
    raw = {
        "detects": [
            {
                "filetype": "PE64",
                "values": [
                    {
                        "name": "Microsoft Linker",
                        "string": "Linker: Microsoft Linker (14.38)",
                        "type": "linker",
                        "version": "14.38",
                    },
                    {
                        "name": "UPX",
                        "string": "Packer: UPX",
                        "type": "packer",
                        "version": "3.96",
                    },
                ],
            }
        ]
    }
    summary = compact_die(raw)
    assert summary["filetype"] == "PE64"
    assert summary["packed"] is True
    assert "Microsoft Linker" in summary["detect_names"]
    assert any(item["type"] == "compiler" or item["type"] == "linker" for item in summary["detects"])


def test_report_json_is_pestats_shaped():
    bundle = {
        "pe": {
            "filename": "sample.exe",
            "file_size_bytes": 10,
            "hashes": {"md5": "a", "sha1": "b", "sha256": "c"},
            "headers": {"machine": "x86_64", "is_dll": False},
            "sections": [{"name": ".text", "entropy": 6.0, "high_entropy": False, "executable": True}],
            "imports": {"KERNEL32.dll": ["CreateFileA"]},
            "exports": [],
            "version_info": {"FileVersion": "1.0"},
            "overlay": {"present": False},
            "tls": {"present": False, "callback_count": 0, "callbacks": []},
            "signature": {"present": False, "status": "not_signed"},
        },
        "tools": {
            "floss": {"raw": {"strings": {"static_strings": [{"string": "keep-me"}]}}},
            "die": {"raw": {"detects": [{"name": "UPX"}]}},
            "capa": {"raw": {"rules": {"example": {}}}},
        },
        "findings": [],
    }
    report = report_json(bundle)
    for key in (
        "filename",
        "file_size_bytes",
        "hashes",
        "headers",
        "sections",
        "imports",
        "exports",
        "version_info",
        "overlay",
        "tls",
        "signature",
    ):
        assert key in report
    assert report["filename"] == "sample.exe"
    assert report["imports"]["KERNEL32.dll"] == ["CreateFileA"]
    assert report["floss"]["strings"]["static_strings"][0]["string"] == "keep-me"
    assert report["die"]["detects"][0]["name"] == "UPX"
    assert "example" in report["capa"]["rules"]
