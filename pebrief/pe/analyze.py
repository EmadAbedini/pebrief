from __future__ import annotations

import datetime as dt
import struct
from pathlib import Path
from typing import Any

import pefile

from pebrief.hashing import hash_bytes
from pebrief.pe.catalog import PACKER_SECTION_HINTS, UNUSUAL_SECTION_NAMES, classify_imports
from pebrief.strings_util import classify_strings, extract_ascii_strings, extract_utf16le_strings
from pebrief.util import HIGH_ENTROPY, decode_pe_name, hex_addr, safe_decode, shannon_entropy, unique


MACHINE_MAP = {
    0x14C: "i386",
    0x8664: "x86_64",
    0x1C0: "ARM",
    0x1C4: "ARMv7",
    0xAA64: "ARM64",
    0x1A2: "Hitachi SH3",
    0x1A8: "Hitachi SH4",
    0x1C2: "Thumb",
    0x200: "Intel Itanium",
    0x266: "MIPS16",
    0x366: "MIPS with FPU",
    0x466: "MIPS16 with FPU",
    0xEBC: "EFI byte code",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
}

SUBSYSTEM_MAP = {
    1: "native",
    2: "Windows GUI",
    3: "Windows CUI",
    5: "OS/2 CUI",
    7: "POSIX CUI",
    9: "Windows CE GUI",
    10: "EFI application",
    11: "EFI boot service driver",
    12: "EFI runtime driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows boot application",
}

DLL_CHARACTERISTICS = {
    0x0020: "HIGH_ENTROPY_VA",
    0x0040: "DYNAMIC_BASE (ASLR)",
    0x0080: "FORCE_INTEGRITY",
    0x0100: "NX_COMPAT (DEP)",
    0x0200: "NO_ISOLATION",
    0x0400: "NO_SEH",
    0x0800: "NO_BIND",
    0x1000: "APPCONTAINER",
    0x2000: "WDM_DRIVER",
    0x4000: "GUARD_CF",
    0x8000: "TERMINAL_SERVER_AWARE",
}

RESOURCE_TYPES = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    7: "FONTDIR",
    8: "FONT",
    9: "ACCELERATOR",
    10: "RCDATA",
    11: "MESSAGETABLE",
    12: "GROUP_CURSOR",
    14: "GROUP_ICON",
    16: "VERSION",
    17: "DLGINCLUDE",
    19: "PLUGPLAY",
    20: "VXD",
    21: "ANICURSOR",
    22: "ANIICON",
    23: "HTML",
    24: "MANIFEST",
}

OVERLAY_MAGIC = {
    b"MZ": "PE/DOS",
    b"PK\x03\x04": "ZIP",
    b"PK\x05\x06": "ZIP empty",
    b"Rar!": "RAR",
    b"7z\xbc\xaf": "7z",
    b"MSCF": "CAB",
    b"\x1f\x8b": "GZIP",
    b"BZh": "BZIP2",
    b"%PDF": "PDF",
    b"\xd0\xcf\x11\xe0": "OLE/CFB",
    b"wzd": "Inno Setup",
}


def analyze_pe(path: Path, data: bytes) -> dict[str, Any]:
    pe = pefile.PE(data=data)
    try:
        sections = _sections(pe)
        imports = _imports(pe)
        delay_imports = _delay_imports(pe)
        exports, export_module = _exports(pe)
        headers = _headers(pe, sections)
        overlay = _overlay(pe, data)
        if overlay.get("present") is False:
            overlay = {
                **overlay,
                "note": "No payload overlay after excluding the Authenticode certificate table."
                if _security_dir_present(pe)
                else None,
            }
        version = _version_info(pe)
        resources = _resources(pe)
        debug = _debug(pe)
        tls = _tls(pe)
        rich = _rich_header(pe)
        signature = _signature(pe, path)
        all_imports = _merge_imports(imports, delay_imports)
        suspicious = classify_imports(all_imports)
        fallback_strings = _fallback_strings(data)
        result = {
            "filename": path.name,
            "path": str(path.resolve()),
            "file_size_bytes": len(data),
            "hashes": hash_bytes(data),
            "imphash": _imphash(pe),
            "headers": headers,
            "dotnet": _dotnet(pe),
            "data_directories": _data_directories(pe),
            "load_config": _load_config(pe),
            "rich_header": rich,
            "sections": sections,
            "imports": imports,
            "delay_imports": delay_imports,
            "bound_imports": _bound_imports(pe),
            "export_module": export_module,
            "exports": exports,
            "import_summary": _import_summary(all_imports, suspicious),
            "suspicious_apis": suspicious,
            "version_info": version,
            "resources": resources,
            "manifest": resources.get("manifest"),
            "debug": debug,
            "tls": tls,
            "overlay": overlay,
            "signature": signature,
            "relocations": _relocations(pe),
            "anomalies": [],
            "packer_hints": _packer_hints(sections),
            "fallback_strings": fallback_strings,
        }
        result["toolchain"] = _toolchain_guess(result)
        result["anomalies"] = _anomalies(result, pe)
        return result
    finally:
        pe.close()


def _headers(pe: pefile.PE, sections: list[dict[str, Any]]) -> dict[str, Any]:
    machine = pe.FILE_HEADER.Machine
    subsystem = pe.OPTIONAL_HEADER.Subsystem
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_section = _section_for_rva(sections, ep)
    timestamp = pe.FILE_HEADER.TimeDateStamp
    try:
        timestamp_utc = dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        timestamp_utc = f"invalid:{timestamp}"
    dll_chars = int(getattr(pe.OPTIONAL_HEADER, "DllCharacteristics", 0) or 0)
    stored_checksum = pe.OPTIONAL_HEADER.CheckSum
    try:
        calculated = pe.generate_checksum()
    except Exception:
        calculated = None
    characteristics = int(pe.FILE_HEADER.Characteristics)
    return {
        "machine": MACHINE_MAP.get(machine, hex_addr(machine)),
        "machine_raw": hex_addr(machine),
        "timestamp": timestamp,
        "timestamp_utc": timestamp_utc,
        "characteristics": hex_addr(characteristics),
        "is_dll": bool(pe.is_dll()),
        "is_exe": bool(pe.is_exe()),
        "is_driver": bool(pe.is_driver()),
        "is_64bit": pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS,
        "subsystem": SUBSYSTEM_MAP.get(subsystem, hex_addr(subsystem)),
        "subsystem_raw": subsystem,
        "image_base": hex_addr(pe.OPTIONAL_HEADER.ImageBase),
        "entry_point_rva": hex_addr(ep),
        "entry_point_va": hex_addr(ep + pe.OPTIONAL_HEADER.ImageBase),
        "entry_point_section": ep_section,
        "section_alignment": pe.OPTIONAL_HEADER.SectionAlignment,
        "file_alignment": pe.OPTIONAL_HEADER.FileAlignment,
        "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
        "size_of_headers": pe.OPTIONAL_HEADER.SizeOfHeaders,
        "size_of_code": pe.OPTIONAL_HEADER.SizeOfCode,
        "size_of_initialized_data": pe.OPTIONAL_HEADER.SizeOfInitializedData,
        "address_of_entry_point": ep,
        "number_of_sections": pe.FILE_HEADER.NumberOfSections,
        "number_of_rva_and_sizes": getattr(pe.OPTIONAL_HEADER, "NumberOfRvaAndSizes", None),
        "linker_version": f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}",
        "os_version": f"{pe.OPTIONAL_HEADER.MajorOperatingSystemVersion}.{pe.OPTIONAL_HEADER.MinorOperatingSystemVersion}",
        "image_version": f"{pe.OPTIONAL_HEADER.MajorImageVersion}.{pe.OPTIONAL_HEADER.MinorImageVersion}",
        "subsystem_version": f"{pe.OPTIONAL_HEADER.MajorSubsystemVersion}.{pe.OPTIONAL_HEADER.MinorSubsystemVersion}",
        "dll_characteristics": hex_addr(dll_chars),
        "dll_characteristics_flags": [label for bit, label in DLL_CHARACTERISTICS.items() if dll_chars & bit],
        "checksum_stored": hex_addr(stored_checksum),
        "checksum_calculated": hex_addr(calculated) if calculated is not None else None,
        "checksum_mismatch": bool(
            stored_checksum
            and calculated is not None
            and stored_checksum != calculated
        ),
    }


def _sections(pe: pefile.PE) -> list[dict[str, Any]]:
    sections = []
    for section in pe.sections:
        data = section.get_data() or b""
        entropy = shannon_entropy(data)
        name = decode_pe_name(section.Name)
        chars = int(section.Characteristics)
        executable = bool(chars & 0x20000000)
        writable = bool(chars & 0x80000000)
        readable = bool(chars & 0x40000000)
        sections.append(
            {
                "name": name,
                "virtual_address": hex_addr(section.VirtualAddress),
                "virtual_size": int(section.Misc_VirtualSize),
                "raw_size": int(section.SizeOfRawData),
                "raw_offset": hex_addr(section.PointerToRawData),
                "pointer_to_raw_data": int(section.PointerToRawData),
                "entropy": entropy,
                "high_entropy": entropy > HIGH_ENTROPY,
                "characteristics": hex_addr(chars),
                "executable": executable,
                "writable": writable,
                "readable": readable,
                "rwx": executable and writable,
                "contains_code": bool(chars & 0x00000020),
                "contains_initialized_data": bool(chars & 0x00000040),
                "contains_uninitialized_data": bool(chars & 0x00000080),
                "virtual_raw_ratio": round(
                    (section.Misc_VirtualSize / section.SizeOfRawData) if section.SizeOfRawData else None,
                    3,
                )
                if section.SizeOfRawData
                else None,
            }
        )
    return sections


def _imports(pe: pefile.PE) -> dict[str, list[str]]:
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return {}
    imports: dict[str, list[str]] = {}
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = decode_pe_name(entry.dll) or "unknown.dll"
        funcs: list[str] = []
        for imp in entry.imports:
            if imp.name:
                funcs.append(decode_pe_name(imp.name) or f"ordinal_{imp.ordinal}")
            else:
                funcs.append(f"ordinal_{imp.ordinal}")
        imports[dll] = unique(funcs)
    return imports


def _delay_imports(pe: pefile.PE) -> dict[str, list[str]]:
    if not hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        return {}
    imports: dict[str, list[str]] = {}
    for entry in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
        dll = decode_pe_name(getattr(entry, "dll", None)) or "unknown.dll"
        funcs: list[str] = []
        for imp in getattr(entry, "imports", []) or []:
            if getattr(imp, "name", None):
                funcs.append(decode_pe_name(imp.name) or f"ordinal_{imp.ordinal}")
            else:
                funcs.append(f"ordinal_{getattr(imp, 'ordinal', '?')}")
        imports[dll] = unique(funcs)
    return imports


def _bound_imports(pe: pefile.PE) -> list[str]:
    if not hasattr(pe, "DIRECTORY_ENTRY_BOUND_IMPORT"):
        return []
    names = []
    for entry in pe.DIRECTORY_ENTRY_BOUND_IMPORT:
        name = decode_pe_name(getattr(entry, "name", None))
        if name:
            names.append(name)
    return unique(names)


def _exports(pe: pefile.PE) -> tuple[list[dict[str, Any]], str | None]:
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return [], None
    try:
        dll_name = decode_pe_name(pe.get_string_at_rva(pe.DIRECTORY_ENTRY_EXPORT.struct.Name))
    except Exception:
        dll_name = None
    exports = []
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        exports.append(
            {
                "name": decode_pe_name(exp.name) if exp.name else None,
                "ordinal": exp.ordinal,
                "address": hex_addr(exp.address),
                "forwarder": decode_pe_name(getattr(exp, "forwarder", None)),
            }
        )
    return exports, dll_name


def _version_info(pe: pefile.PE) -> dict[str, str]:
    info: dict[str, str] = {}
    try:
        for fileinfo in pe.FileInfo or []:
            entries = fileinfo if isinstance(fileinfo, list) else [fileinfo]
            for entry in entries:
                if not hasattr(entry, "StringTable"):
                    continue
                for table in entry.StringTable:
                    for key, value in table.entries.items():
                        k = decode_pe_name(key) or str(key)
                        v = decode_pe_name(value) or str(value)
                        info[k] = v
    except Exception:
        return info
    return info


def _resources(pe: pefile.PE) -> dict[str, Any]:
    result: dict[str, Any] = {
        "present": hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"),
        "types": [],
        "counts": {},
        "manifest": None,
        "version_present": False,
        "icon_present": False,
    }
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return result
    counts: dict[str, int] = {}
    manifest_chunks: list[str] = []
    try:
        for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            type_name = _resource_type_name(entry)
            counts[type_name] = counts.get(type_name, 0)
            for item in _iter_resource_leaves(entry):
                counts[type_name] += 1
                data = _resource_bytes(pe, item)
                if type_name == "MANIFEST" and data:
                    text = data.decode("utf-8", errors="replace").strip()
                    if text:
                        manifest_chunks.append(text[:8000])
                if type_name == "VERSION":
                    result["version_present"] = True
                if type_name in {"ICON", "GROUP_ICON"}:
                    result["icon_present"] = True
    except Exception:
        pass
    result["counts"] = counts
    result["types"] = sorted(counts)
    if manifest_chunks:
        result["manifest"] = manifest_chunks[0]
    return result


def _resource_type_name(entry: Any) -> str:
    if getattr(entry, "name", None) is not None:
        return decode_pe_name(str(entry.name)) or "NAMED"
    ident = getattr(entry, "id", None)
    if ident in RESOURCE_TYPES:
        return RESOURCE_TYPES[ident]
    return str(ident)


def _iter_resource_leaves(entry: Any) -> list[Any]:
    leaves = []
    directory = getattr(entry, "directory", None)
    if directory is None:
        return [entry]
    for sub in directory.entries:
        if hasattr(sub, "directory"):
            leaves.extend(_iter_resource_leaves(sub))
        else:
            leaves.append(sub)
    return leaves


def _resource_bytes(pe: pefile.PE, item: Any) -> bytes | None:
    data_entry = getattr(item, "data", None)
    if data_entry is None:
        return None
    struct_entry = getattr(data_entry, "struct", data_entry)
    rva = getattr(struct_entry, "OffsetToData", None)
    size = getattr(struct_entry, "Size", None)
    if rva is None or size is None:
        return None
    try:
        return pe.get_data(rva, size)
    except Exception:
        return None


def _debug(pe: pefile.PE) -> dict[str, Any]:
    result: dict[str, Any] = {"present": False, "entries": [], "pdb_path": None, "guid": None}
    if not hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        return result
    result["present"] = True
    for entry in pe.DIRECTORY_ENTRY_DEBUG:
        info: dict[str, Any] = {
            "type": getattr(entry.struct, "Type", None),
            "type_name": _debug_type_name(getattr(entry.struct, "Type", None)),
        }
        parsed = getattr(entry, "entry", None)
        if parsed is not None:
            pdb = decode_pe_name(getattr(parsed, "PdbFileName", None))
            guid = getattr(parsed, "PdbSig_String", None) or getattr(parsed, "Signature_String", None)
            age = getattr(parsed, "Age", None)
            if pdb:
                info["pdb_path"] = pdb
                result["pdb_path"] = result["pdb_path"] or pdb
            if guid:
                info["guid"] = str(guid)
                result["guid"] = result["guid"] or str(guid)
            if age is not None:
                info["age"] = age
        result["entries"].append(info)
    return result


def _debug_type_name(value: int | None) -> str | None:
    mapping = {
        0: "UNKNOWN",
        1: "COFF",
        2: "CODEVIEW",
        3: "FPO",
        4: "MISC",
        5: "EXCEPTION",
        6: "FIXUP",
        7: "OMAP_TO_SRC",
        8: "OMAP_FROM_SRC",
        9: "BORLAND",
        10: "RESERVED10",
        11: "CLSID",
        16: "REPRO",
        20: "EX_DLLCHARACTERISTICS",
    }
    if value is None:
        return None
    return mapping.get(value, str(value))


def _tls(pe: pefile.PE) -> dict[str, Any]:
    if not hasattr(pe, "DIRECTORY_ENTRY_TLS") or pe.DIRECTORY_ENTRY_TLS is None:
        return {"present": False, "callback_count": 0, "callbacks": []}
    tls = pe.DIRECTORY_ENTRY_TLS.struct
    callbacks_va = int(getattr(tls, "AddressOfCallBacks", 0) or 0)
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    result = {
        "present": True,
        "address_of_callbacks": hex_addr(callbacks_va),
        "start_address_of_raw_data": hex_addr(getattr(tls, "StartAddressOfRawData", None)),
        "end_address_of_raw_data": hex_addr(getattr(tls, "EndAddressOfRawData", None)),
        "address_of_index": hex_addr(getattr(tls, "AddressOfIndex", None)),
        "size_of_zero_fill": getattr(tls, "SizeOfZeroFill", None),
        "characteristics": hex_addr(getattr(tls, "Characteristics", None)),
        "callback_count": 0,
        "callbacks": [],
    }
    if not callbacks_va:
        return result
    rva = callbacks_va - image_base if callbacks_va >= image_base else callbacks_va
    is_64 = pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
    width = 8 if is_64 else 4
    callbacks: list[str] = []
    for index in range(256):
        try:
            chunk = pe.get_data(rva + index * width, width)
        except Exception:
            break
        if not chunk or len(chunk) < width:
            break
        value = struct.unpack("<Q" if is_64 else "<I", chunk)[0]
        if value == 0:
            break
        callbacks.append(hex_addr(value) or hex(value))
    result["callbacks"] = callbacks
    result["callback_count"] = len(callbacks)
    return result


def _overlay(pe: pefile.PE, data: bytes) -> dict[str, Any]:
    offset = _overlay_offset(pe, len(data))
    if offset is None or offset >= len(data):
        return {"present": False}
    blob = data[offset:]
    if not blob:
        return {"present": False}
    entropy = shannon_entropy(blob)
    magic = blob[:8]
    kind = None
    for sig, label in OVERLAY_MAGIC.items():
        if blob.startswith(sig):
            kind = label
            break
    return {
        "present": True,
        "start_offset": hex_addr(offset),
        "start_offset_int": offset,
        "size_bytes": len(blob),
        "entropy": entropy,
        "high_entropy": entropy > HIGH_ENTROPY,
        "magic_hex": magic.hex(),
        "magic_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in magic),
        "guessed_type": kind,
        "md5": hash_bytes(blob)["md5"],
        "sha256": hash_bytes(blob)["sha256"],
        "note": None,
    }


def _overlay_offset(pe: pefile.PE, file_size: int) -> int | None:
    ends = [0]
    for section in pe.sections:
        start = int(section.PointerToRawData)
        size = int(section.SizeOfRawData)
        if start:
            ends.append(start + size)
    last = max(ends)
    try:
        security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        cert_off = int(security.VirtualAddress)
        cert_size = int(security.Size)
    except Exception:
        cert_off = cert_size = 0
    overlay = last
    if cert_off and cert_size:
        cert_end = cert_off + cert_size
        if overlay <= cert_off:
            overlay = cert_end
        elif overlay < cert_end:
            overlay = cert_end
    if overlay < file_size:
        return overlay
    return None


def _signature(pe: pefile.PE, path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "present": False,
        "status": "not_signed",
        "virtual_address": None,
        "size_bytes": None,
        "signer_name": None,
        "issuer": None,
        "serial_number": None,
        "not_before": None,
        "not_after": None,
        "cert_chain": [],
        "verification_error": None,
    }
    try:
        security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    except Exception:
        return result
    if not security.VirtualAddress or not security.Size:
        return result
    result["present"] = True
    result["virtual_address"] = hex_addr(security.VirtualAddress)
    result["size_bytes"] = int(security.Size)
    result["status"] = "present_no_verify"
    signed_cls = _signed_pe_class()
    if signed_cls is None:
        result["verification_error"] = "signify is not available"
        return result
    try:
        with path.open("rb") as handle:
            signed = signed_cls(handle)
            signed_datas = list(_iter_signed_datas(signed))
            chain: list[dict[str, Any]] = []
            for signed_data in signed_datas:
                certs = list(getattr(signed_data, "certificates", []) or [])
                signer_info = getattr(signed_data, "signer_info", None)
                signer_cert = getattr(signer_info, "certificate", None) if signer_info else None
                for cert in certs:
                    chain.append(_cert_info(cert))
                if signer_cert:
                    info = _cert_info(signer_cert)
                    result["signer_name"] = info.get("subject")
                    result["issuer"] = info.get("issuer")
                    result["serial_number"] = info.get("serial")
                    result["not_before"] = info.get("not_before")
                    result["not_after"] = info.get("not_after")
            result["cert_chain"] = chain
            if not result["signer_name"] and chain:
                leaf = chain[-1]
                result["signer_name"] = leaf.get("subject")
                result["issuer"] = leaf.get("issuer")
                result["serial_number"] = leaf.get("serial")
                result["not_before"] = leaf.get("not_before")
                result["not_after"] = leaf.get("not_after")
            try:
                signed.verify()
                result["status"] = "valid"
            except Exception as exc:
                result["status"] = "invalid"
                result["verification_error"] = str(exc)
    except Exception as exc:
        result["status"] = "parse_error"
        result["verification_error"] = str(exc)
    result["signer_expired"] = _cert_expired(result.get("not_after"))
    return result


def _cert_expired(not_after: Any) -> bool | None:
    if not not_after:
        return None
    try:
        text = str(not_after).replace("Z", "+00:00")
        parsed = dt.datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed < dt.datetime.now(dt.timezone.utc)
    except (TypeError, ValueError):
        return None


def _signed_pe_class() -> Any | None:
    try:
        from signify.authenticode.signed_file import SignedPEFile

        return SignedPEFile
    except Exception:
        try:
            from signify.authenticode import SignedPEFile

            return SignedPEFile
        except Exception:
            return None


def _iter_signed_datas(signed: Any) -> list[Any]:
    for name in ("iter_embedded_signatures", "iter_signatures", "iter_signed_datas"):
        method = getattr(signed, name, None)
        if callable(method):
            try:
                return list(method())
            except TypeError:
                try:
                    return list(method(include_nested=False))
                except Exception:
                    continue
            except Exception:
                continue
    datas = getattr(signed, "signed_datas", None)
    if datas is None:
        return []
    return list(datas)


def _cert_info(cert: Any) -> dict[str, Any]:
    subject = getattr(getattr(cert, "subject", None), "dn", None) or getattr(cert, "subject", None)
    issuer = getattr(getattr(cert, "issuer", None), "dn", None) or getattr(cert, "issuer", None)
    not_before = (
        getattr(cert, "not_valid_before_utc", None)
        or getattr(cert, "not_valid_before", None)
        or getattr(cert, "valid_from", None)
    )
    not_after = (
        getattr(cert, "not_valid_after_utc", None)
        or getattr(cert, "not_valid_after", None)
        or getattr(cert, "valid_to", None)
    )
    return {
        "subject": str(subject) if subject is not None else None,
        "issuer": str(issuer) if issuer is not None else None,
        "serial": str(getattr(cert, "serial_number", None) or getattr(cert, "serial", None)),
        "not_before": str(not_before) if not_before is not None else None,
        "not_after": str(not_after) if not_after is not None else None,
    }


def _rich_header(pe: pefile.PE) -> dict[str, Any]:
    try:
        rich = pe.parse_rich_header()
    except Exception:
        rich = None
    if not rich:
        return {"present": False}
    values = rich.get("values") or []
    records = []
    for i in range(0, len(values), 2):
        try:
            compid = int(values[i])
            count = int(values[i + 1])
        except (IndexError, TypeError, ValueError):
            continue
        records.append(
            {
                "compid": hex_addr(compid),
                "product_id": (compid >> 16) & 0xFFFF,
                "build_id": compid & 0xFFFF,
                "count": count,
            }
        )
    checksum = rich.get("checksum")
    return {
        "present": True,
        "checksum": hex_addr(checksum) if isinstance(checksum, int) else checksum,
        "record_count": len(records),
        "records": records[:40],
    }


def _dotnet(pe: pefile.PE) -> dict[str, Any]:
    try:
        clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
    except Exception:
        return {"present": False}
    present = bool(clr.VirtualAddress and clr.Size)
    result: dict[str, Any] = {
        "present": present,
        "clr_rva": hex_addr(clr.VirtualAddress) if present else None,
        "clr_size": int(clr.Size) if present else 0,
    }
    if not present:
        return result
    try:
        cor20 = pe.parse_clr_header() if hasattr(pe, "parse_clr_header") else None
        if cor20:
            result["major_runtime_version"] = getattr(cor20, "MajorRuntimeVersion", None)
            result["minor_runtime_version"] = getattr(cor20, "MinorRuntimeVersion", None)
            result["flags"] = hex_addr(getattr(cor20, "Flags", None))
    except Exception:
        pass
    return result


def _data_directories(pe: pefile.PE) -> list[dict[str, Any]]:
    names = {v: k for k, v in pefile.DIRECTORY_ENTRY.items()}
    out = []
    for index, entry in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        if not entry.VirtualAddress and not entry.Size:
            continue
        out.append(
            {
                "index": index,
                "name": names.get(index, f"DIRECTORY_{index}"),
                "rva": hex_addr(entry.VirtualAddress),
                "size": int(entry.Size),
            }
        )
    return out


def _load_config(pe: pefile.PE) -> dict[str, Any] | None:
    if not hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
        return None
    cfg = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    fields = [
        "GuardCFCheckFunctionPointer",
        "GuardCFDispatchFunctionPointer",
        "GuardCFFunctionTable",
        "GuardCFFunctionCount",
        "GuardFlags",
        "SecurityCookie",
        "SEHandlerTable",
        "SEHandlerCount",
        "Size",
    ]
    data: dict[str, Any] = {}
    for field in fields:
        if hasattr(cfg, field):
            value = getattr(cfg, field)
            data[field] = hex_addr(value) if isinstance(value, int) and value > 0xFF else value
    return data or None


def _relocations(pe: pefile.PE) -> dict[str, Any]:
    present = hasattr(pe, "DIRECTORY_ENTRY_BASERELOC")
    count = 0
    if present:
        try:
            count = len(pe.DIRECTORY_ENTRY_BASERELOC)
        except Exception:
            count = 0
    return {"present": present, "block_count": count}


def _imphash(pe: pefile.PE) -> str | None:
    try:
        value = pe.get_imphash()
        return value or None
    except Exception:
        return None


def _import_summary(imports: dict[str, list[str]], suspicious: dict[str, list[str]]) -> dict[str, Any]:
    dlls = sorted(imports)
    total = sum(len(v) for v in imports.values())
    return {
        "dll_count": len(dlls),
        "function_count": total,
        "dlls": dlls,
        "suspicious_category_count": len(suspicious),
        "top_dlls": sorted(dlls, key=lambda name: len(imports[name]), reverse=True)[:12],
    }


def _merge_imports(*tables: dict[str, list[str]]) -> dict[str, list[str]]:
    merged: dict[str, list[str]] = {}
    for table in tables:
        for dll, names in table.items():
            merged.setdefault(dll, [])
            merged[dll].extend(names)
            merged[dll] = unique(merged[dll])
    return merged


def _section_for_rva(sections: list[dict[str, Any]], rva: int) -> str | None:
    for section in sections:
        start = int(section["virtual_address"], 16)
        size = max(int(section["virtual_size"]), int(section["raw_size"]))
        if start <= rva < start + max(size, 1):
            return section["name"]
    return None


def _packer_hints(sections: list[dict[str, Any]]) -> list[str]:
    names = {section["name"] for section in sections}
    hits = []
    for packer, hints in PACKER_SECTION_HINTS.items():
        if any(hint in names for hint in hints):
            hits.append(packer)
    return hits


def _fallback_strings(data: bytes) -> dict[str, Any]:
    ascii_strings = extract_ascii_strings(data, minimum=6, limit=6000)
    wide_strings = extract_utf16le_strings(data, minimum=6, limit=2500)
    interesting = classify_strings(ascii_strings + wide_strings)
    return {
        "ascii_count": len(ascii_strings),
        "utf16_count": len(wide_strings),
        "interesting": interesting,
        "sample": unique(ascii_strings[:40] + wide_strings[:20])[:50],
    }


def _security_dir_present(pe: pefile.PE) -> bool:
    try:
        security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    except Exception:
        return False
    return bool(security.VirtualAddress and security.Size)


def _toolchain_guess(result: dict[str, Any]) -> list[str]:
    hints: list[str] = []
    headers = result.get("headers") or {}
    imports = {name.lower() for name in (result.get("imports") or {})}
    rich = result.get("rich_header") or {}
    linker = str(headers.get("linker_version") or "")
    if linker.startswith("2.") and not rich.get("present"):
        hints.append(f"GNU linker {linker}")
    if "msvcrt.dll" in imports and not rich.get("present"):
        hints.append("Likely MinGW/GCC (msvcrt imports, no MSVC Rich header)")
    version = result.get("version_info") or {}
    product = " ".join(str(value) for value in version.values())
    if "git" in product.lower():
        hints.append("Version info identifies Git for Windows")
    return unique(hints)


def _anomalies(result: dict[str, Any], pe: pefile.PE) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    headers = result["headers"]
    sections = result["sections"]
    overlay = result["overlay"]
    tls = result["tls"]
    signature = result["signature"]
    imports = result["imports"]
    debug = result["debug"]

    def add(severity: str, title: str, detail: str) -> None:
        findings.append({"severity": severity, "title": title, "detail": detail})

    if headers.get("checksum_mismatch"):
        add("medium", "PE checksum mismatch", "Stored checksum does not match the calculated checksum.")
    if headers.get("entry_point_section") not in {".text", "CODE", "text"} and headers.get("entry_point_section"):
        add(
            "medium",
            "Entry point outside typical code section",
            f"Entry point is in '{headers.get('entry_point_section')}'.",
        )
    if headers.get("entry_point_section") is None:
        add("high", "Entry point not in any section", "AddressOfEntryPoint does not fall inside a mapped section.")
    for section in sections:
        if section["rwx"]:
            add("high", "RWX section", f"Section '{section['name']}' is readable, writable, and executable.")
        if section["high_entropy"] and section["executable"]:
            add(
                "medium",
                "High-entropy executable section",
                f"Section '{section['name']}' entropy is {section['entropy']} — likely packed or encrypted.",
            )
        if section["name"] in UNUSUAL_SECTION_NAMES or not section["name"]:
            add("low", "Unusual section name", f"Section name '{section['name'] or '(empty)'}' is uncommon.")
        if section["virtual_raw_ratio"] and section["virtual_raw_ratio"] > 10:
            add(
                "medium",
                "Virtual size much larger than raw size",
                f"Section '{section['name']}' virtual/raw ratio is {section['virtual_raw_ratio']}.",
            )
    if result["packer_hints"]:
        add("high", "Packer section names", "Section names match: " + ", ".join(result["packer_hints"]))
    if overlay.get("present") and overlay.get("high_entropy"):
        add(
            "medium",
            "High-entropy overlay",
            f"Overlay is {overlay['size_bytes']} bytes with entropy {overlay['entropy']}.",
        )
    if overlay.get("guessed_type") in {"ZIP", "RAR", "7z", "CAB", "PE/DOS"}:
        add("medium", "Overlay looks like a nested file", f"Overlay magic suggests {overlay['guessed_type']}.")
    if tls.get("callback_count"):
        mingw = any("mingw" in str(item).lower() or "gnu linker" in str(item).lower() for item in (result.get("toolchain") or []))
        add(
            "medium" if mingw else "high",
            "TLS callbacks present",
            (
                "TLS callbacks run before the entry point: "
                + ", ".join(tls.get("callbacks") or [])
                + (". Common in MinGW CRT; not by itself malicious." if mingw else "")
            ),
        )
    version = result.get("version_info") or {}
    original = (version.get("OriginalFilename") or "").strip()
    if original and original.lower() not in {result.get("filename", "").lower(), ""}:
        add(
            "info",
            "On-disk name differs from version OriginalFilename",
            f"filename={result.get('filename')} OriginalFilename={original}",
        )
    if signature.get("status") == "invalid":
        add("high", "Authenticode verification failed", signature.get("verification_error") or "Signature is invalid.")
    if not imports:
        add("medium", "No imports", "Import table is empty — common for packers, shellcode loaders, and .NET natives.")
    elif result["import_summary"]["function_count"] <= 8 and not result["dotnet"]["present"]:
        add("medium", "Very small import table", "Few imported APIs; the binary may resolve APIs dynamically or be packed.")
    suspicious = result["suspicious_apis"]
    strong_injection = {
        "virtualallocex",
        "writeprocessmemory",
        "ntwritevirtualmemory",
        "createremotethread",
        "createremotethreadex",
        "ntcreatethreadex",
        "rtlcreateuserthread",
        "queueuserapc",
        "ntqueueapcthread",
        "ntunmapviewofsection",
        "zwunmapviewofsection",
    }
    injection_hits = [
        item.split("!", 1)[-1].lower()
        for item in suspicious.get("process_injection") or []
    ]
    if len(set(injection_hits) & strong_injection) >= 2:
        add("high", "Injection-capable API set", "Imports include remote memory/thread APIs used for process injection.")
    if "credential_access" in suspicious:
        add("medium", "Credential-related APIs", "Imports suggest credential or token access.")
    if "keylog_ui" in suspicious:
        add("medium", "Input/screen capture APIs", "Keyboard, clipboard, or screen capture APIs are imported.")
    ts = headers.get("timestamp") or 0
    if ts == 0:
        add("low", "Null PE timestamp", "TimeDateStamp is 0; may be stripped or rebuilt.")
    elif ts >= 0xF0000000:
        add("low", "Abnormal PE timestamp", f"TimeDateStamp looks invalid: {headers.get('timestamp_utc')}.")
    if debug.get("pdb_path"):
        pdb = str(debug["pdb_path"])
        if any(part in pdb.lower() for part in ("malware", "crack", "hack", "rat", "stealer", "bypass")):
            add("medium", "Suspicious PDB path", pdb)
    if result["dotnet"]["present"]:
        add("info", ".NET assembly", "CLR directory is present.")
    flags = headers.get("dll_characteristics_flags") or []
    if "NX_COMPAT (DEP)" not in flags:
        add("low", "DEP not advertised", "NX_COMPAT is missing from DllCharacteristics.")
    if "DYNAMIC_BASE (ASLR)" not in flags:
        add("low", "ASLR not advertised", "DYNAMIC_BASE is missing from DllCharacteristics.")
    warnings = [safe_decode(w) for w in (getattr(pe, "get_warnings", lambda: [])() or [])]
    warnings = [w for w in warnings if w]
    for warning in warnings[:12]:
        add("low", "pefile warning", warning)
    return findings
