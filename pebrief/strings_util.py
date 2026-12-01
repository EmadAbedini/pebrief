from __future__ import annotations

import re
from typing import Iterable

from pebrief.util import clip, unique


_URL = re.compile(r"https?://[^\s\"'<>]{4,200}", re.I)
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b")
_VERSIONISH_IP = re.compile(r"^(?:\d+\.\d+\.0\.0|0\.0\.\d+\.\d+)$")
_EMAIL = re.compile(r"\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b", re.I)
_GUID = re.compile(
    r"\b[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\b",
    re.I,
)
_WIN_PATH = re.compile(r"[A-Za-z]:\\[^\s\"']{3,180}")
_UNC = re.compile(r"\\\\[^\s\"']{3,180}")
_REGISTRY = re.compile(r"\b(?:HK(?:EY_)?(?:LM|CU|CR|U|CC)|CurrentVersion|Software\\)[^\s\"']{0,160}", re.I)
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|us|uk|de|ir|in|br|jp)\b", re.I)
_USER_AGENT = re.compile(r"Mozilla/\d|User-Agent:", re.I)
_BASE64 = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")
_HEXBLOB = re.compile(r"\b(?:[0-9A-Fa-f]{2}){16,}\b")
_CERT_HOST = re.compile(
    r"(?:crl\.|ocsp\.|cps\.|comodoca|sectigo|digicert|verisign|usertrust|globalsign|thawte|godaddy|letsencrypt)",
    re.I,
)
_CERT_URL_TRIM = re.compile(r"(https?://\S+?\.(?:crl|crt|p7c|cer))", re.I)
_NOISY_KEYWORD = re.compile(r"^(?:kernel32(?:\.dll)?|ntdll(?:\.dll)?|GetProcAddress|LoadLibrary[AW]?)$", re.I)
_INTERESTING_WORDS = re.compile(
    r"(?:powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|schtasks|"
    r"bitsadmin|certutil|whoami|net user|mimikatz|lsass|ntdll|kernel32|"
    r"VirtualAlloc|CreateRemoteThread|WriteProcessMemory|GetProcAddress|"
    r"LoadLibrary|WinExec|ShellExecute|InternetOpen|HttpSend|WSAStartup|"
    r"CryptEncrypt|AES|RC4|XOR key|base64|token|password|passwd|credential|"
    r"mutex|named pipe|\\\\\.\\pipe|AppData|Temp\\|Startup|RunOnce|"
    r"debugger|sandbox|vmware|virtualbox|wireshark|procmon)",
    re.I,
)


def extract_ascii_strings(data: bytes, minimum: int = 5, limit: int = 8000) -> list[str]:
    strings: list[str] = []
    buf = bytearray()
    for byte in data:
        if 32 <= byte < 127:
            buf.append(byte)
            continue
        if len(buf) >= minimum:
            strings.append(buf.decode("ascii", errors="ignore"))
            if len(strings) >= limit:
                return strings
        buf.clear()
    if len(buf) >= minimum and len(strings) < limit:
        strings.append(buf.decode("ascii", errors="ignore"))
    return strings


def extract_utf16le_strings(data: bytes, minimum: int = 5, limit: int = 4000) -> list[str]:
    strings: list[str] = []
    buf = bytearray()
    i = 0
    length = len(data) - 1
    while i < length:
        lo, hi = data[i], data[i + 1]
        if hi == 0 and 32 <= lo < 127:
            buf.append(lo)
            i += 2
            continue
        if len(buf) >= minimum:
            strings.append(buf.decode("ascii", errors="ignore"))
            if len(strings) >= limit:
                return strings
        buf.clear()
        i += 2 if hi == 0 else 1
    if len(buf) >= minimum and len(strings) < limit:
        strings.append(buf.decode("ascii", errors="ignore"))
    return strings


def classify_strings(values: Iterable[str], cap_per_bucket: int = 40) -> dict[str, list[str]]:
    buckets: dict[str, list[str]] = {
        "urls": [],
        "certificate_urls": [],
        "ipv4": [],
        "emails": [],
        "guids": [],
        "windows_paths": [],
        "registry": [],
        "domains": [],
        "user_agents": [],
        "base64_like": [],
        "hex_blobs": [],
        "keywords": [],
    }
    for raw in values:
        text = raw.strip()
        if not text or len(text) > 4000:
            continue
        urls, cert_urls = _split_urls(_URL.findall(text))
        _add_matches(buckets["urls"], urls, cap_per_bucket)
        _add_matches(buckets["certificate_urls"], cert_urls, cap_per_bucket)
        _add_matches(buckets["ipv4"], [ip for ip in _IPV4.findall(text) if not _VERSIONISH_IP.match(ip)], cap_per_bucket)
        _add_matches(buckets["emails"], _EMAIL.findall(text), cap_per_bucket)
        _add_matches(buckets["guids"], _GUID.findall(text), cap_per_bucket)
        _add_matches(buckets["windows_paths"], _WIN_PATH.findall(text) + _UNC.findall(text), cap_per_bucket)
        _add_matches(buckets["registry"], _REGISTRY.findall(text), cap_per_bucket)
        if _USER_AGENT.search(text):
            _add_matches(buckets["user_agents"], [clip(text, 180)], cap_per_bucket)
        if _INTERESTING_WORDS.search(text) and not _NOISY_KEYWORD.fullmatch(text.strip()):
            _add_matches(buckets["keywords"], [clip(text, 180)], cap_per_bucket)
        if len(text) <= 180:
            domains = [m.group(0) for m in _DOMAIN.finditer(text) if not _CERT_HOST.search(m.group(0))]
            _add_matches(buckets["domains"], domains, cap_per_bucket)
        if 40 <= len(text) <= 400 and _BASE64.fullmatch(text):
            _add_matches(buckets["base64_like"], [clip(text, 120)], min(cap_per_bucket, 15))
        if 32 <= len(text) <= 256 and _HEXBLOB.fullmatch(text):
            _add_matches(buckets["hex_blobs"], [clip(text, 120)], min(cap_per_bucket, 10))
    return {key: unique(value) for key, value in buckets.items() if value}


def _split_urls(matches: list[str]) -> tuple[list[str], list[str]]:
    urls: list[str] = []
    certs: list[str] = []
    for match in matches:
        cleaned = match
        trimmed = _CERT_URL_TRIM.search(match)
        if trimmed:
            cleaned = trimmed.group(1)
        if _CERT_HOST.search(cleaned):
            certs.append(cleaned)
        else:
            urls.append(cleaned)
    return urls, certs


def _add_matches(bucket: list[str], matches: list[str], cap: int) -> None:
    for match in matches:
        cleaned = clip(match, 200)
        if cleaned and cleaned not in bucket and len(bucket) < cap:
            bucket.append(cleaned)
