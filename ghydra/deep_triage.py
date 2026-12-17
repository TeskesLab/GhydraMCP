"""Deep binary triage: LIEF/header layout, Mandiant capa, FLARE FLOSS, and firmware extraction."""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional

from . import triage as _triage
from .core import deep_triage as _core

TRIAGE_NO_FILE = "TRIAGE_NO_FILE"
TRIAGE_UNREADABLE = "TRIAGE_UNREADABLE"
TRIAGE_TOOL_MISSING = "TRIAGE_TOOL_MISSING"
TRIAGE_TIMEOUT = "TRIAGE_TIMEOUT"
TRIAGE_UNSAFE_PATH = "TRIAGE_UNSAFE_PATH"
TRIAGE_ERROR = "TRIAGE_ERROR"


class DeepTriageError(Exception):
    """Structured error raised by deep binary triage and firmware extraction helpers."""

    def __init__(self, code: str, message: str, *, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.hint = hint

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"code": self.code, "error": str(self)}
        if self.hint:
            payload["hint"] = self.hint
        return payload


def _require_file(path: str) -> str:
    target = os.path.abspath(os.path.expanduser(str(path or "").strip()))
    if not target or not os.path.isfile(target):
        raise DeepTriageError(
            TRIAGE_NO_FILE,
            f"Binary or artifact file not found: {path!r}",
            hint="Verify the file path exists and points to a regular file.",
        )
    if not os.access(target, os.R_OK):
        raise DeepTriageError(
            TRIAGE_UNREADABLE,
            f"Binary or artifact is not readable: {target}",
            hint="Check file permissions.",
        )
    return target


def _bounded_timeout(timeout_sec: float) -> float:
    val = float(timeout_sec) if timeout_sec else _core.DEFAULT_TRIAGE_TIMEOUT
    return min(max(1.0, val), _core.MAX_TRIAGE_TIMEOUT)


def _safe_find_spec(module_name: str):
    """Safely look up *module_name* without raising when parent packages are absent."""
    top = str(module_name or "").split(".", 1)[0]
    try:
        if top and top != module_name and importlib.util.find_spec(top) is None:
            return None
        return importlib.util.find_spec(module_name)
    except (ModuleNotFoundError, ValueError):
        return None


def check_backends() -> Dict[str, Any]:
    """Report availability of optional deep-triage backends and CLI tools."""
    lief_ok = _safe_find_spec("lief") is not None
    lief_version = None
    if lief_ok:
        try:
            lief_mod = importlib.import_module("lief")
            lief_version = getattr(lief_mod, "__version__", None)
        except Exception:
            lief_ok = False

    capa_bin = shutil.which("capa")
    capa_mod = _safe_find_spec("capa") is not None
    floss_bin = shutil.which("floss")
    floss_mod = _safe_find_spec("floss") is not None
    unblob_bin = shutil.which("unblob")
    binwalk_bin = shutil.which("binwalk")

    return {
        "builtin_header_parser": True,
        "lief": {"available": lief_ok, "version": lief_version},
        "capa": {"available": bool(capa_bin or capa_mod), "cli": capa_bin, "module": capa_mod},
        "floss": {"available": bool(floss_bin or floss_mod), "cli": floss_bin, "module": floss_mod},
        "unblob": {"available": bool(unblob_bin), "cli": unblob_bin},
        "binwalk": {"available": bool(binwalk_bin), "cli": binwalk_bin},
    }


def _lief_endianness(binary_path: str, fmt_name: str) -> str:
    """The byte order recorded in the image's own magic, or ``unknown`` — never a guess."""
    fmt = str(fmt_name or "").lower()
    if fmt == "pe":
        return "little"
    try:
        with open(binary_path, "rb") as handle:
            head = handle.read(8)
    except OSError:
        return "unknown"
    if len(head) < 6:
        return "unknown"
    if head[:4] == b"\x7fELF":
        return {1: "little", 2: "big"}.get(head[5], "unknown")
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return "big"
    if head[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "little"
    return "unknown"


def _lief_bits(parsed: Any, binary_path: str, fmt_name: str) -> int:
    """Derive executable bitness (32, 64, or 0) from actual LIEF headers or magic bytes."""
    header = getattr(parsed, "header", None)
    fmt = str(fmt_name or "").lower()
    if fmt == "elf" and header is not None:
        id_class = str(getattr(header, "identity_class", "") or "").upper()
        if "64" in id_class:
            return 64
        if "32" in id_class:
            return 32
    if fmt == "pe":
        opt = getattr(parsed, "optional_header", None)
        magic = getattr(opt, "magic", None) if opt is not None else None
        if magic is not None:
            magic_text = str(magic).upper()
            if "PE32_PLUS" in magic_text or magic == 0x20B:
                return 64
            if "PE32" in magic_text or magic == 0x10B:
                return 32
    if fmt in ("macho", "mach-o") and header is not None:
        magic = getattr(header, "magic", None)
        if magic is not None:
            magic_text = str(magic).upper()
            if "64" in magic_text or magic in (0xFEEDFACF, 0xCFFAEDFE):
                return 64
            if magic in (0xFEEDFACE, 0xCEFAEDFE) or "MAGIC" in magic_text or "CIGAM" in magic_text:
                return 32
    is_64_attr = getattr(header, "is_64", None) if header is not None else None
    if isinstance(is_64_attr, bool):
        return 64 if is_64_attr else 32
    try:
        with open(binary_path, "rb") as handle:
            head = handle.read(4096)
        return int(_core.parse_basic_binary_header(head).get("bits") or 0)
    except OSError:
        return 0


def _extract_lief_raw(binary_path: str) -> Optional[Dict[str, Any]]:
    if _safe_find_spec("lief") is None:
        return None
    try:
        lief = importlib.import_module("lief")
        parsed = lief.parse(binary_path)
    except Exception:
        return None
    if parsed is None:
        return None

    # Handle Mach-O FatBinary by taking the first slice while noting multi-arch.
    notes: List[str] = []
    if type(parsed).__name__ == "FatBinary":
        count = len(parsed)
        if count <= 0:
            return None
        notes.append(f"Mach-O FatBinary ({count} slices); inspecting slice 0")
        parsed = parsed.at(0)

    fmt_name = str(getattr(parsed, "format", "")).split(".")[-1].lower()
    header = getattr(parsed, "header", None)
    arch = "unknown"
    bits = _lief_bits(parsed, binary_path, fmt_name)
    endian = _lief_endianness(binary_path, fmt_name)
    entry = getattr(parsed, "entrypoint", 0) or 0
    image_base = getattr(parsed, "imagebase", 0) or 0
    libraries = [str(lib) for lib in (getattr(parsed, "libraries", []) or [])]
    sections: List[Dict[str, Any]] = []
    for sec in getattr(parsed, "sections", []) or []:
        sections.append(
            {
                "name": str(getattr(sec, "name", "")),
                "virtual_address": hex(int(getattr(sec, "virtual_address", 0) or 0)),
                "virtual_size": int(getattr(sec, "virtual_size", 0) or getattr(sec, "size", 0) or 0),
                "raw_size": int(getattr(sec, "size", 0) or 0),
                "entropy": round(float(getattr(sec, "entropy", 0.0) or 0.0), 3),
            }
        )

    mitigations: Dict[str, Any] = {
        "nx": bool(getattr(parsed, "has_nx", False)),
        "pie": bool(getattr(parsed, "is_pie", False)),
    }
    if hasattr(parsed, "relro"):
        mitigations["relro"] = str(getattr(parsed, "relro")).split(".")[-1].lower()
    if hasattr(parsed, "has_canary"):
        mitigations["canary"] = bool(getattr(parsed, "has_canary"))
    if hasattr(parsed, "has_signatures"):
        mitigations["authenticode"] = bool(getattr(parsed, "has_signatures"))

    if hasattr(parsed, "concrete") and hasattr(parsed.concrete, "machine_type"):
        arch = str(parsed.concrete.machine_type).split(".")[-1].lower()
    elif header is not None and hasattr(header, "machine_type"):
        arch = str(header.machine_type).split(".")[-1].lower()
    elif header is not None and hasattr(header, "cpu_type"):
        arch = str(header.cpu_type).split(".")[-1].lower()

    rpaths: List[str] = []
    if hasattr(parsed, "rpath"):
        rp = getattr(parsed, "rpath")
        if rp:
            rpaths.append(str(rp))

    overlay_info = None
    overlay = getattr(parsed, "overlay", None)
    if overlay is not None and len(overlay) > 0:
        overlay_info = {"size": len(overlay)}

    return {
        "format": fmt_name or "unknown",
        "arch": arch,
        "bits": bits,
        "endian": endian,
        "entry_point": hex(int(entry)),
        "image_base": hex(int(image_base)),
        "mitigations": mitigations,
        "sections": sections,
        "libraries": libraries,
        "rpaths": rpaths,
        "imports_count": len(list(getattr(parsed, "imported_functions", []) or [])),
        "exports_count": len(list(getattr(parsed, "exported_functions", []) or [])),
        "overlay": overlay_info,
        "notes": notes,
    }


def inspect_layout(binary_path: str) -> Dict[str, Any]:
    """Inspect executable layout, mitigations, sections, and imports using LIEF or fallback headers."""
    target = _require_file(binary_path)
    file_size = os.path.getsize(target)
    with open(target, "rb") as fh:
        head_bytes = fh.read(16384)

    backend = "lief"
    raw = _extract_lief_raw(target)
    if raw is None:
        backend = "builtin"
        raw = _core.parse_basic_binary_header(head_bytes, file_size=file_size)
        try:
            ov = _triage.overview(target)
            if isinstance(ov, dict):
                facts = ov.get("facts") if isinstance(ov.get("facts"), dict) else {}
                details = ov.get("details") if isinstance(ov.get("details"), dict) else {}

                if raw.get("format") in (None, "", "unknown") and ov.get("format"):
                    raw["format"] = ov.get("format")

                if not raw.get("image_base"):
                    if facts.get("image_base"):
                        raw["image_base"] = str(facts["image_base"])
                    elif isinstance(details.get("program_headers"), list):
                        ph_base = None
                        for ph in details["program_headers"]:
                            if not isinstance(ph, dict) or ph.get("type") != "PT_LOAD":
                                continue
                            try:
                                va = int(str(ph.get("vaddr") or "0"), 16)
                                off = int(str(ph.get("offset") or "0"), 16)
                            except ValueError:
                                continue
                            cand = va - off if va >= off else va
                            if ph_base is None or cand < ph_base:
                                ph_base = cand
                        if ph_base is not None:
                            raw["image_base"] = hex(ph_base)

                if not raw.get("sections"):
                    if details.get("sections"):
                        raw["sections"] = details.get("sections")
                    elif details.get("section_headers"):
                        elf_secs: List[Dict[str, Any]] = []
                        for sec in details.get("section_headers") or []:
                            if not isinstance(sec, dict):
                                continue
                            sname = str(sec.get("name") or "")
                            raw_sz = sec.get("size")
                            try:
                                ssize = int(raw_sz, 0) if isinstance(raw_sz, str) and raw_sz.strip() else int(raw_sz or 0)
                            except (TypeError, ValueError):
                                continue
                            stype = str(sec.get("type") or "").strip()
                            if not sname and ssize == 0:
                                continue
                            is_nobits = stype.upper() in ("SHT_NOBITS", "0X8", "8")
                            elf_secs.append({
                                "name": sname,
                                "virtual_address": str(sec.get("address") or "0x0"),
                                "virtual_size": ssize,
                                "raw_size": 0 if is_nobits else ssize,
                                "type": stype,
                            })
                        if elf_secs:
                            raw["sections"] = elf_secs
                    elif details.get("segments"):
                        macho_secs: List[Dict[str, Any]] = []
                        for seg in details.get("segments") or []:
                            if not isinstance(seg, dict):
                                continue
                            macho_secs.append({
                                "name": str(seg.get("name") or ""),
                                "virtual_address": str(seg.get("vmaddr") or "0x0"),
                                "virtual_size": int(seg.get("vmsize") or 0),
                                "raw_size": int(seg.get("filesize") or 0),
                            })
                        if macho_secs:
                            raw["sections"] = macho_secs
                    elif ov.get("sections"):
                        raw["sections"] = ov.get("sections")

                if not raw.get("libraries"):
                    if details.get("needed"):
                        raw["libraries"] = [str(lib) for lib in details["needed"] if lib]
                    elif isinstance(details.get("imports"), list):
                        pe_libs = [
                            str(imp["dll"])
                            for imp in details["imports"]
                            if isinstance(imp, dict) and imp.get("dll")
                        ]
                        if pe_libs:
                            raw["libraries"] = pe_libs
                    elif ov.get("libraries"):
                        raw["libraries"] = ov.get("libraries")

                if not raw.get("imports_count"):
                    if facts.get("import_count"):
                        raw["imports_count"] = int(facts["import_count"])
                    elif isinstance(details.get("imports"), list):
                        imp_total = 0
                        for imp in details["imports"]:
                            if isinstance(imp, dict):
                                imp_total += len(imp.get("functions") or [])
                            else:
                                imp_total += 1
                        if imp_total:
                            raw["imports_count"] = imp_total
                    elif ov.get("imports"):
                        raw["imports_count"] = len(ov.get("imports") or [])

                if not raw.get("exports_count"):
                    if facts.get("export_count"):
                        raw["exports_count"] = int(facts["export_count"])
                    elif details.get("exports"):
                        raw["exports_count"] = len(details.get("exports") or [])
                    elif ov.get("exports"):
                        raw["exports_count"] = len(ov.get("exports") or [])
        except Exception:
            pass

    normalized = _core.normalize_lief_layout(raw)
    normalized["backend"] = backend
    normalized["path"] = target
    normalized["size"] = file_size
    return normalized


def _resolve_cli_or_module(cli_name: str, module_name: str) -> List[str]:
    cli = shutil.which(cli_name)
    if cli:
        return [cli]
    if _safe_find_spec(module_name) is not None:
        return [sys.executable, "-m", module_name]
    raise DeepTriageError(
        TRIAGE_TOOL_MISSING,
        f"'{cli_name}' CLI or Python module '{module_name}' is not installed.",
        hint=f"Install the optional triage extra or add '{cli_name}' to PATH.",
    )


def scan_capa(
    binary_path: str,
    *,
    rules_dir: str = "",
    timeout_sec: float = _core.DEFAULT_TRIAGE_TIMEOUT,
    max_items: int = 200,
) -> Dict[str, Any]:
    """Run Mandiant capa (-j) against *binary_path* and return normalized capabilities."""
    target = _require_file(binary_path)
    timeout = _bounded_timeout(timeout_sec)
    cmd = _resolve_cli_or_module("capa", "capa.main")
    args = cmd + ["-j"]
    if str(rules_dir or "").strip():
        args.extend(["-r", os.path.abspath(os.path.expanduser(str(rules_dir).strip()))])
    args.append(target)

    try:
        proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise DeepTriageError(
            TRIAGE_TIMEOUT,
            f"capa timed out after {timeout:.0f}s on {target}",
            hint="Increase timeout_sec or narrow capa rules_dir.",
        ) from exc
    except OSError as exc:
        raise DeepTriageError(TRIAGE_ERROR, f"Failed to execute capa: {exc}") from exc

    stdout_text = (proc.stdout or "").strip()
    if not stdout_text:
        stderr_tail = (proc.stderr or "").strip()[-400:]
        raise DeepTriageError(
            TRIAGE_ERROR,
            f"capa produced no JSON output (exit={proc.returncode}): {stderr_tail}",
        )
    try:
        raw = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        raise DeepTriageError(TRIAGE_ERROR, f"capa returned invalid JSON: {exc}") from exc

    result = _core.normalize_capa_report(raw, max_items=max_items)
    result["path"] = target
    return result


def scan_floss(
    binary_path: str,
    *,
    min_len: int = 4,
    timeout_sec: float = _core.DEFAULT_TRIAGE_TIMEOUT,
    max_strings: int = 500,
) -> Dict[str, Any]:
    """Run FLARE FLOSS (-j) against *binary_path* and return normalized obfuscated strings."""
    target = _require_file(binary_path)
    timeout = _bounded_timeout(timeout_sec)
    cmd = _resolve_cli_or_module("floss", "floss.main")
    args = cmd + ["-j", "-n", str(max(2, int(min_len))), target]

    try:
        proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise DeepTriageError(
            TRIAGE_TIMEOUT,
            f"floss timed out after {timeout:.0f}s on {target}",
            hint="Increase timeout_sec for large binaries.",
        ) from exc
    except OSError as exc:
        raise DeepTriageError(TRIAGE_ERROR, f"Failed to execute floss: {exc}") from exc

    stdout_text = (proc.stdout or "").strip()
    if not stdout_text:
        stderr_tail = (proc.stderr or "").strip()[-400:]
        raise DeepTriageError(
            TRIAGE_ERROR,
            f"floss produced no JSON output (exit={proc.returncode}): {stderr_tail}",
        )
    try:
        raw = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        raise DeepTriageError(TRIAGE_ERROR, f"floss returned invalid JSON: {exc}") from exc

    result = _core.normalize_floss_report(raw, max_strings=max_strings)
    result["path"] = target
    return result


def _snapshot_files(root: str) -> set[str]:
    """Relative paths of the regular files under *root*, for a before/after snapshot."""
    found: set[str] = set()
    for cur, _dirs, files in os.walk(root, followlinks=False):
        for fname in files:
            found.add(os.path.relpath(os.path.join(cur, fname), root).replace("\\", "/"))
    return found


def _resolve_safe_output_dir(artifact_path: str, output_dir: str) -> str:
    raw = str(output_dir or "").strip()
    if not raw:
        digest = _core.extract_digest(artifact_path)
        dest = tempfile.mkdtemp(prefix=f"ghydra-extract-{digest}-")
    else:
        expanded = os.path.abspath(os.path.expanduser(raw))
        if os.path.islink(expanded):
            raise DeepTriageError(
                TRIAGE_UNSAFE_PATH,
                f"Extraction output_dir must not be a symlink: {expanded}",
            )
        dest = expanded
    real_dest = os.path.realpath(dest)
    forbidden = {os.path.realpath("/"), os.path.realpath(os.path.expanduser("~"))}
    if real_dest in forbidden:
        raise DeepTriageError(
            TRIAGE_UNSAFE_PATH,
            f"Refusing to extract into top-level directory: {real_dest}",
            hint="Provide a dedicated empty subdirectory for extraction.",
        )
    os.makedirs(dest, exist_ok=True)
    return dest


def extract_artifact(
    artifact_path: str,
    *,
    output_dir: str = "",
    backend: str = "auto",
    max_depth: int = 3,
    timeout_sec: float = 180.0,
    max_files: int = 2000,
) -> Dict[str, Any]:
    """Extract firmware/container *artifact_path* using unblob or binwalk safely."""
    target = _require_file(artifact_path)
    timeout = _bounded_timeout(timeout_sec)
    depth = min(max(1, int(max_depth)), 8)
    pref = str(backend or "auto").strip().lower()
    if pref not in ("auto", "unblob", "binwalk"):
        raise DeepTriageError(
            TRIAGE_ERROR,
            f"Unsupported extraction backend: {backend!r}",
            hint="Choose one of 'auto', 'unblob', or 'binwalk'.",
        )

    unblob_bin = shutil.which("unblob")
    binwalk_bin = shutil.which("binwalk")
    chosen = ""
    if pref == "unblob":
        if not unblob_bin:
            raise DeepTriageError(TRIAGE_TOOL_MISSING, "unblob CLI not found on PATH.")
        chosen = "unblob"
    elif pref == "binwalk":
        if not binwalk_bin:
            raise DeepTriageError(TRIAGE_TOOL_MISSING, "binwalk CLI not found on PATH.")
        chosen = "binwalk"
    else:
        if unblob_bin:
            chosen = "unblob"
        elif binwalk_bin:
            chosen = "binwalk"
        else:
            raise DeepTriageError(
                TRIAGE_TOOL_MISSING,
                "Neither unblob nor binwalk is installed on PATH.",
                hint="Install unblob or binwalk to extract firmware and nested containers.",
            )

    dest = _resolve_safe_output_dir(target, output_dir)
    before = _snapshot_files(dest)
    if chosen == "unblob":
        args = [unblob_bin, "-e", dest, "-d", str(depth), target]
    else:
        args = [binwalk_bin, "-e", "-M", "-d", str(depth), "-C", dest, target]

    try:
        proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise DeepTriageError(
            TRIAGE_TIMEOUT,
            f"{chosen} timed out after {timeout:.0f}s extracting {target}",
        ) from exc
    except OSError as exc:
        raise DeepTriageError(TRIAGE_ERROR, f"Failed to execute {chosen}: {exc}") from exc

    produced = _snapshot_files(dest) - before
    if proc.returncode != 0 and not produced:
        stderr_tail = (proc.stderr or proc.stdout or "").strip()[-400:]
        raise DeepTriageError(
            TRIAGE_ERROR,
            f"{chosen} failed (exit={proc.returncode}): {stderr_tail}",
        )

    real_dest = os.path.realpath(dest)
    entries: List[Dict[str, Any]] = []
    for root, dirs, files in os.walk(dest, followlinks=False):
        safe_dirs: List[str] = []
        for dname in dirs:
            dfull = os.path.join(root, dname)
            rel_d = os.path.relpath(dfull, dest).replace("\\", "/")
            if os.path.islink(dfull):
                entries.append({"path": rel_d, "is_symlink": True})
                continue
            if not _core.is_safe_relative_entry(rel_d):
                entries.append({"path": rel_d, "is_symlink": False})
                continue
            safe_dirs.append(dname)
        dirs[:] = safe_dirs

        for fname in files:
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, dest).replace("\\", "/")
            if rel not in produced:
                continue
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                entries.append({"path": rel, "is_symlink": True})
                continue
            if not stat.S_ISREG(st.st_mode):
                entries.append({"path": f"../non-regular/{rel}", "is_symlink": False})
                continue
            real_file = os.path.realpath(full)
            if not (real_file == real_dest or real_file.startswith(real_dest + os.sep)):
                entries.append({"path": f"../{rel}", "is_symlink": False})
                continue
            size = int(st.st_size)
            head = b""
            try:
                with open(full, "rb") as fh:
                    head = fh.read(64)
            except OSError:
                pass
            entries.append({"path": rel, "size": size, "head": head, "is_symlink": False})

    summary = _core.classify_extracted_tree(entries, max_files=max_files)
    summary["backend"] = chosen
    summary["path"] = target
    summary["output_dir"] = dest
    return summary
