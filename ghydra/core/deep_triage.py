"""Pure helpers for deep binary layout, capa/FLOSS normalization, and extraction trees."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List

MAX_TRIAGE_ITEMS = 500
MAX_EXTRACT_FILES = 2000
DEFAULT_TRIAGE_TIMEOUT = 120.0
MAX_TRIAGE_TIMEOUT = 600.0

_UNSAFE_REL_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_ELF_MACHINE_MAP = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    243: "riscv",
}

_PE_MACHINE_MAP = {
    0x014C: ("x86", 32),
    0x8664: ("x86_64", 64),
    0x01C0: ("arm", 32),
    0x01C4: ("arm", 32),
    0xAA64: ("aarch64", 64),
}

_MACHO_CPU_MAP = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "aarch64",
    18: "ppc",
}


def extract_digest(artifact_path: str) -> str:
    """Return a short deterministic hex digest identifying an artifact path."""
    return hashlib.sha256(str(artifact_path).encode("utf-8")).hexdigest()[:16]


def is_safe_relative_entry(rel: Any) -> bool:
    """Return True when *rel* is a safe relative archive entry path."""
    if not isinstance(rel, str):
        return False
    text = rel.strip()
    if not text or "\x00" in text:
        return False
    if text.startswith("/") or text.startswith("\\"):
        return False
    if _UNSAFE_REL_DRIVE_RE.match(text):
        return False
    normalized = text.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part and part != "."]
    if not parts:
        return False
    return ".." not in parts


def _u16(data: bytes, offset: int, endian: str = "little") -> int:
    return int.from_bytes(data[offset : offset + 2], endian)


def _u32(data: bytes, offset: int, endian: str = "little") -> int:
    return int.from_bytes(data[offset : offset + 4], endian)


def _u64(data: bytes, offset: int, endian: str = "little") -> int:
    return int.from_bytes(data[offset : offset + 8], endian)


def sniff_executable_format(head_bytes: bytes) -> str:
    """Identify coarse binary or firmware format from leading magic bytes."""
    if not isinstance(head_bytes, (bytes, bytearray)) or len(head_bytes) < 4:
        return "unknown"
    data = bytes(head_bytes)
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ"):
        return "pe"
    if data[:4] == b"\xca\xfe\xba\xbe":
        # Big-endian CAFEBABE is shared by Java .class files and universal
        # Mach-O fat binaries: Java .class headers store major version >= 45
        # at offset 6 (u16 BE), whereas Mach-O fat stores nfat_arch there.
        if len(data) >= 8:
            major = _u16(data, 6, "big")
            if 45 <= major <= 100:
                return "class"
        return "mach-o"
    magic32 = _u32(data, 0, "little")
    if magic32 in (0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE, 0xCAFEBABE):
        return "mach-o"
    if data.startswith(b"dex\n"):
        return "dex"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if data.startswith(b"hsqs") or data.startswith(b"sqsh"):
        return "squashfs"
    if data.startswith(b"Compressed ROMFS"):
        return "cramfs"
    if _u32(data, 0, "big") == 0x27051956:
        return "uimage"
    return "unknown"


def _parse_elf_header(data: bytes) -> Dict[str, Any]:
    if len(data) < 52:
        return {"format": "elf", "notes": ["truncated ELF header"]}
    ei_class = data[4]
    ei_data = data[5]
    bits = 64 if ei_class == 2 else (32 if ei_class == 1 else 0)
    endian = "little" if ei_data == 1 else ("big" if ei_data == 2 else "unknown")
    if endian not in ("little", "big"):
        return {"format": "elf", "bits": bits, "endian": endian, "notes": ["unknown ELF endianness"]}
    e_type = _u16(data, 16, endian)
    e_machine = _u16(data, 18, endian)
    type_map = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
    entry = 0
    e_phoff = 0
    e_phentsize = 0
    e_phnum = 0
    if bits == 64 and len(data) >= 64:
        entry = _u64(data, 24, endian)
        e_phoff = _u64(data, 32, endian)
        e_phentsize = _u16(data, 54, endian)
        e_phnum = _u16(data, 56, endian)
    elif bits == 32 and len(data) >= 52:
        entry = _u32(data, 24, endian)
        e_phoff = _u32(data, 28, endian)
        e_phentsize = _u16(data, 42, endian)
        e_phnum = _u16(data, 44, endian)

    load_base = None
    min_phent = 56 if bits == 64 else 32
    if e_phoff > 0 and e_phnum > 0 and e_phentsize >= min_phent:
        for idx in range(min(e_phnum, 128)):
            off = e_phoff + idx * e_phentsize
            if off + e_phentsize > len(data):
                break
            p_type = _u32(data, off, endian)
            if p_type == 1:  # PT_LOAD
                if bits == 64:
                    p_offset = _u64(data, off + 8, endian)
                    p_vaddr = _u64(data, off + 16, endian)
                else:
                    p_offset = _u32(data, off + 4, endian)
                    p_vaddr = _u32(data, off + 8, endian)
                cand = p_vaddr - p_offset if p_vaddr >= p_offset else p_vaddr
                if load_base is None or cand < load_base:
                    load_base = cand

    if load_base is not None:
        image_base = hex(load_base)
    elif e_type == 3:  # ET_DYN
        image_base = "0x0"
    else:
        image_base = ""

    return {
        "format": "elf",
        "arch": _ELF_MACHINE_MAP.get(e_machine, f"machine_{e_machine}"),
        "bits": bits,
        "endian": endian,
        "type": type_map.get(e_type, f"type_{e_type}"),
        "entry_point": hex(entry),
        "image_base": image_base,
    }


def _parse_pe_header(data: bytes) -> Dict[str, Any]:
    if len(data) < 64:
        return {"format": "pe", "notes": ["truncated DOS header"]}
    e_lfanew = _u32(data, 0x3C, "little")
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return {"format": "pe", "notes": ["missing or out-of-window PE signature"]}
    coff_off = e_lfanew + 4
    machine = _u16(data, coff_off, "little")
    num_sections = _u16(data, coff_off + 2, "little")
    opt_size = _u16(data, coff_off + 16, "little")
    characteristics = _u16(data, coff_off + 18, "little")
    arch, bits = _PE_MACHINE_MAP.get(machine, (f"machine_0x{machine:x}", 0))
    opt_off = coff_off + 20
    entry_rva = 0
    image_base = 0
    is_dll = bool(characteristics & 0x2000)
    dll_chars = 0
    if opt_size >= 24 and opt_off + 24 <= len(data):
        magic = _u16(data, opt_off, "little")
        entry_rva = _u32(data, opt_off + 16, "little")
        if magic == 0x20B and opt_off + 72 <= len(data):
            bits = 64
            image_base = _u64(data, opt_off + 24, "little")
            dll_chars = _u16(data, opt_off + 70, "little")
        elif magic == 0x10B and opt_off + 72 <= len(data):
            bits = 32
            image_base = _u32(data, opt_off + 28, "little")
            dll_chars = _u16(data, opt_off + 70, "little")
    sections: List[Dict[str, Any]] = []
    sec_off = opt_off + opt_size
    for idx in range(min(num_sections, 64)):
        cur = sec_off + idx * 40
        if cur + 40 > len(data):
            break
        raw_name = data[cur : cur + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize = _u32(data, cur + 8, "little")
        va = _u32(data, cur + 12, "little")
        rsize = _u32(data, cur + 16, "little")
        schars = _u32(data, cur + 36, "little")
        sections.append(
            {
                "name": raw_name,
                "virtual_address": hex(image_base + va),
                "virtual_size": vsize,
                "raw_size": rsize,
                "readable": bool(schars & 0x40000000),
                "writable": bool(schars & 0x80000000),
                "executable": bool(schars & 0x20000000),
            }
        )
    return {
        "format": "pe",
        "arch": arch,
        "bits": bits,
        "endian": "little",
        "type": "DLL" if is_dll else "EXE",
        "entry_point": hex(image_base + entry_rva) if entry_rva else "0x0",
        "image_base": hex(image_base),
        "mitigations": {
            "aslr": bool(dll_chars & 0x0040),
            "nx": bool(dll_chars & 0x0100),
            "cfg": bool(dll_chars & 0x4000),
        },
        "sections": sections,
    }


def _parse_macho_header(data: bytes) -> Dict[str, Any]:
    if len(data) < 28:
        return {"format": "mach-o", "notes": ["truncated Mach-O header"]}
    magic_le = _u32(data, 0, "little")
    if magic_le in (0xFEEDFACE, 0xFEEDFACF):
        endian = "little"
        bits = 64 if magic_le == 0xFEEDFACF else 32
    elif magic_le in (0xCEFAEDFE, 0xCFFAEDFE):
        endian = "big"
        bits = 64 if magic_le == 0xCFFAEDFE else 32
    else:
        return {"format": "mach-o", "type": "FAT_UNIVERSAL", "endian": "big"}
    cputype = _u32(data, 4, endian)
    filetype = _u32(data, 12, endian)
    return {
        "format": "mach-o",
        "arch": _MACHO_CPU_MAP.get(cputype, f"cpu_{cputype}"),
        "bits": bits,
        "endian": endian,
        "type": f"filetype_{filetype}",
    }


def parse_basic_binary_header(head_bytes: bytes, file_size: int = 0) -> Dict[str, Any]:
    """Parse basic ELF, PE, Mach-O, or DEX header metadata from *head_bytes*."""
    fmt = sniff_executable_format(head_bytes)
    result: Dict[str, Any]
    if fmt == "elf":
        result = _parse_elf_header(head_bytes)
    elif fmt == "pe":
        result = _parse_pe_header(head_bytes)
    elif fmt == "mach-o":
        result = _parse_macho_header(head_bytes)
    elif fmt == "dex":
        result = {"format": "dex", "arch": "dalvik", "bits": 32, "endian": "little"}
    else:
        result = {"format": fmt}
    if file_size > 0:
        result["file_size"] = int(file_size)
    return result


def normalize_lief_layout(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a binary layout payload from LIEF or built-in fallback parsers."""
    src = dict(raw or {})
    sections = list(src.get("sections") or [])[:MAX_TRIAGE_ITEMS]
    libraries = [str(item) for item in (src.get("libraries") or [])[:MAX_TRIAGE_ITEMS]]
    rpaths = [str(item) for item in (src.get("rpaths") or [])[:MAX_TRIAGE_ITEMS]]
    mitigations = dict(src.get("mitigations") or {})
    raw_base = src.get("image_base")
    if isinstance(raw_base, int) and not isinstance(raw_base, bool):
        norm_base = hex(raw_base)
    elif raw_base in (None, ""):
        norm_base = ""
    else:
        norm_base = str(raw_base)
    return {
        "format": str(src.get("format") or "unknown"),
        "arch": str(src.get("arch") or "unknown"),
        "bits": int(src.get("bits") or 0),
        "endian": str(src.get("endian") or "unknown"),
        "type": str(src.get("type") or ""),
        "entry_point": str(src.get("entry_point") or "0x0"),
        "image_base": norm_base,
        "mitigations": mitigations,
        "sections": sections,
        "sections_count": int(src.get("sections_count") if src.get("sections_count") is not None else len(sections)),
        "libraries": libraries,
        "libraries_count": int(src.get("libraries_count") if src.get("libraries_count") is not None else len(libraries)),
        "rpaths": rpaths,
        "imports_count": int(src.get("imports_count") or 0),
        "exports_count": int(src.get("exports_count") or 0),
        "signature": src.get("signature"),
        "overlay": src.get("overlay"),
        "notes": [str(item) for item in (src.get("notes") or [])],
    }


def _extract_capa_match_count(rule_obj: Dict[str, Any]) -> int:
    matches = rule_obj.get("matches")
    if isinstance(matches, list):
        return len(matches)
    if isinstance(matches, dict):
        return len(matches)
    return 0


def _extract_capa_addresses(rule_obj: Dict[str, Any], limit: int = 16) -> List[str]:
    out: List[str] = []
    matches = rule_obj.get("matches")
    items = matches if isinstance(matches, list) else (list(matches.keys()) if isinstance(matches, dict) else [])
    for entry in items:
        addr = None
        if isinstance(entry, (list, tuple)) and entry:
            first = entry[0]
            if isinstance(first, dict):
                addr = first.get("value")
            else:
                addr = first
        elif isinstance(entry, dict):
            loc = entry.get("location")
            if isinstance(loc, dict):
                addr = loc.get("value")
            elif entry.get("value") is not None:
                addr = entry.get("value")
        else:
            addr = entry
        if isinstance(addr, int):
            out.append(hex(addr))
        elif isinstance(addr, str) and addr.strip():
            out.append(addr.strip())
        if len(out) >= limit:
            break
    return out


def normalize_capa_report(raw: Any, *, max_items: int = 200) -> Dict[str, Any]:
    """Normalize Mandiant capa JSON output into bounded capabilities and ATT&CK summary."""
    cap = min(max(1, int(max_items)), MAX_TRIAGE_ITEMS)
    payload = raw if isinstance(raw, dict) else {}
    meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
    rules_map = payload.get("rules") if isinstance(payload.get("rules"), dict) else {}

    tactic_counts: Dict[str, int] = {}
    namespace_counts: Dict[str, int] = {}
    items: List[Dict[str, Any]] = []

    for rule_name, rule_obj in rules_map.items():
        if not isinstance(rule_obj, dict):
            continue
        rmeta = rule_obj.get("meta") if isinstance(rule_obj.get("meta"), dict) else {}
        ns = str(rmeta.get("namespace") or "uncategorized")
        namespace_counts[ns] = namespace_counts.get(ns, 0) + 1

        attck_entries: List[Dict[str, str]] = []
        raw_attck = rmeta.get("attack") or rmeta.get("att&ck") or []
        if isinstance(raw_attck, list):
            for entry in raw_attck:
                if isinstance(entry, dict):
                    tactic = str(entry.get("tactic") or "")
                    technique = str(entry.get("technique") or "")
                    rid = str(entry.get("id") or "")
                    if tactic:
                        tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
                    attck_entries.append({"id": rid, "tactic": tactic, "technique": technique})

        mbc_entries: List[str] = []
        raw_mbc = rmeta.get("mbc") or []
        if isinstance(raw_mbc, list):
            for entry in raw_mbc:
                if isinstance(entry, dict):
                    parts = [str(entry.get(k) or "") for k in ("objective", "behavior", "method") if entry.get(k)]
                    if parts:
                        mbc_entries.append("::".join(parts))

        if len(items) < cap:
            items.append(
                {
                    "name": str(rmeta.get("name") or rule_name),
                    "namespace": ns,
                    "matches": _extract_capa_match_count(rule_obj),
                    "addresses": _extract_capa_addresses(rule_obj),
                    "attack": attck_entries,
                    "mbc": mbc_entries,
                }
            )

    items.sort(key=lambda item: (-item["matches"], item["namespace"], item["name"]))
    sample_info = meta.get("sample") if isinstance(meta.get("sample"), dict) else {}
    return {
        "rules_total": len(rules_map),
        "returned": len(items),
        "truncated": len(rules_map) > len(items),
        "attck_tactics": tactic_counts,
        "namespaces": namespace_counts,
        "sample": {
            "md5": sample_info.get("md5"),
            "sha256": sample_info.get("sha256"),
        },
        "capabilities": items,
    }


def _collect_floss_bucket(entries: Any, cap: int) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    if cap <= 0 or not isinstance(entries, list):
        return out
    for item in entries:
        if isinstance(item, dict):
            text = str(item.get("string") or "")
            addr = item.get("address") or item.get("decoding_routine") or item.get("function")
            encoding = str(item.get("encoding") or "")
        elif isinstance(item, str):
            text = item
            addr = None
            encoding = ""
        else:
            continue
        if not text:
            continue
        key = (text, str(addr or ""))
        if key in seen:
            continue
        seen.add(key)
        entry: Dict[str, Any] = {"string": text}
        if addr is not None:
            entry["address"] = hex(addr) if isinstance(addr, int) else str(addr)
        if encoding:
            entry["encoding"] = encoding
        out.append(entry)
        if len(out) >= cap:
            break
    return out


def normalize_floss_report(raw: Any, *, max_strings: int = 500) -> Dict[str, Any]:
    """Normalize FLARE FLOSS JSON output prioritizing decoded, stack, and tight strings."""
    cap = min(max(1, int(max_strings)), MAX_TRIAGE_ITEMS)
    payload = raw if isinstance(raw, dict) else {}
    strings_obj = payload.get("strings") if isinstance(payload.get("strings"), dict) else payload

    raw_decoded = strings_obj.get("decoded_strings") or []
    raw_stack = strings_obj.get("stack_strings") or []
    raw_tight = strings_obj.get("tight_strings") or []
    raw_static = strings_obj.get("static_strings") or []

    remaining = cap
    decoded = _collect_floss_bucket(raw_decoded, remaining)
    remaining = max(0, remaining - len(decoded))
    stack = _collect_floss_bucket(raw_stack, remaining)
    remaining = max(0, remaining - len(stack))
    tight = _collect_floss_bucket(raw_tight, remaining)
    remaining = max(0, remaining - len(tight))
    static = _collect_floss_bucket(raw_static, remaining)

    counts = {
        "decoded": len(raw_decoded) if isinstance(raw_decoded, list) else 0,
        "stack": len(raw_stack) if isinstance(raw_stack, list) else 0,
        "tight": len(raw_tight) if isinstance(raw_tight, list) else 0,
        "static": len(raw_static) if isinstance(raw_static, list) else 0,
    }
    return {
        "counts": counts,
        "total": sum(counts.values()),
        "returned": len(decoded) + len(stack) + len(tight) + len(static),
        "decoded": decoded,
        "stack": stack,
        "tight": tight,
        "static": static,
    }


def classify_extracted_tree(entries: List[Dict[str, Any]], *, max_files: int = 2000) -> Dict[str, Any]:
    """Summarize an extracted archive directory tree and flag unsafe entries and executables."""
    cap = min(max(1, int(max_files)), MAX_EXTRACT_FILES)
    total_files = 0
    total_bytes = 0
    unsafe_entries: List[str] = []
    symlinks: List[str] = []
    by_format: Dict[str, int] = {}
    executables: List[Dict[str, Any]] = []
    archives: List[Dict[str, Any]] = []
    files: List[Dict[str, Any]] = []

    for item in entries or []:
        if not isinstance(item, dict):
            continue
        rel = str(item.get("path") or "")
        if item.get("is_symlink"):
            symlinks.append(rel)
            continue
        if not is_safe_relative_entry(rel):
            unsafe_entries.append(rel)
            continue
        size = int(item.get("size") or 0)
        head = item.get("head")
        fmt = str(item.get("format") or (sniff_executable_format(head) if isinstance(head, (bytes, bytearray)) else "unknown"))
        total_files += 1
        total_bytes += max(0, size)
        by_format[fmt] = by_format.get(fmt, 0) + 1
        record = {"path": rel, "size": size, "format": fmt}
        if fmt in ("elf", "pe", "mach-o", "dex") and len(executables) < MAX_TRIAGE_ITEMS:
            executables.append(record)
        elif fmt in ("zip", "squashfs", "cramfs", "uimage") and len(archives) < MAX_TRIAGE_ITEMS:
            archives.append(record)
        if len(files) < cap:
            files.append(record)

    return {
        "total_files": total_files,
        "total_bytes": total_bytes,
        "truncated": total_files > len(files),
        "unsafe_entries": unsafe_entries,
        "symlinks_skipped": symlinks,
        "by_format": by_format,
        "executables": executables,
        "archives": archives,
        "files": files,
    }
