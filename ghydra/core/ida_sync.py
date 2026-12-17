"""Pure-Python diff and sync planning between Ghidra and IDA Pro.

Contains zero I/O or global state so ``scripts/gen_core.py`` can splice it into
``bridge_mcp_hydra.py`` without duplication.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

SYNC_DIRECTIONS = ("ghidra-to-ida", "ida-to-ghidra")

MAX_EXPORT_STEM_LEN = 120

WINDOWS_RESERVED_STEMS = (
    "con", "prn", "aux", "nul",
    "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
    "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
)

_GENERIC_NAME_RE = re.compile(
    r"^(?:FUN_|sub_|LAB_|loc_|j_sub_|nullsub_)[0-9a-fA-F]+$",
    re.IGNORECASE,
)

_PATH_DRIVE_RE = re.compile(r"^[A-Za-z]:")

IDALIB_EXPORT_SCRIPT = r'''
import hashlib, json, os, re, sys
target, out_dir, funcs_json, max_fns, include_disasm = sys.argv[1:6]
claim_token = sys.argv[6] if len(sys.argv) > 6 else ""

def _atomically_write_text(dest_path, content):
    if os.path.islink(dest_path):
        raise OSError(f"Refusing to overwrite symlink {dest_path}")
    tmp_path = f"{dest_path}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, dest_path)
    except Exception:
        try:
            if os.path.lexists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise

def _record_attempt(filename):
    try:
        with open(os.path.join(out_dir, ".ghydra_attempt"), "a", encoding="utf-8") as fh:
            fh.write(filename + "\n")
    except OSError:
        pass

def _verify_claim(record_worker=False):
    if not claim_token:
        return
    marker_path = os.path.join(out_dir, ".streaming")
    lock_path = os.path.join(out_dir, ".streaming.lock")
    os.makedirs(out_dir, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    locked = False
    try:
        if os.name == "nt":
            import msvcrt
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        locked = True
        with open(marker_path, "r", encoding="utf-8") as mf:
            raw = json.load(mf)
        if not isinstance(raw, dict) or raw.get("token") != claim_token:
            sys.stderr.write("CLAIM_LOST: streaming claim replaced\n")
            sys.exit(14)
        if record_worker and raw.get("worker_pid") != os.getpid():
            raw["worker_pid"] = os.getpid()
            tmp_marker = marker_path + f".tmp.{os.getpid()}"
            with open(tmp_marker, "w", encoding="utf-8") as mf:
                json.dump(raw, mf)
                mf.write("\n")
            os.replace(tmp_marker, marker_path)
    except SystemExit:
        raise
    except Exception:
        sys.stderr.write("CLAIM_LOST: unable to verify streaming claim\n")
        sys.exit(14)
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass

_verify_claim(record_worker=True)
wanted = [str(f).strip() for f in json.loads(funcs_json) if str(f).strip()]
wanted_set = set(wanted)
wanted_lower = {w.lower() for w in wanted}
max_count = int(max_fns)
want_asm = include_disasm == "1"
try:
    import idapro
except ImportError as exc:
    sys.stderr.write("MISSING_IDAPRO: " + str(exc) + "\n")
    sys.exit(12)

rc = idapro.open_database(target, run_auto_analysis=True)
if rc:
    sys.stderr.write(f"OPEN_FAILED ({rc}): {target}\n")
    sys.exit(13)

try:
    import idaapi, idautils, ida_funcs, ida_hexrays, ida_lines, ida_nalt
    idaapi.auto_wait()
    has_hexrays = bool(ida_hexrays.init_hexrays_plugin())
    if has_hexrays and hasattr(ida_hexrays, "set_decompiler_timeout"):
        try:
            per_fn_ms = int(os.environ.get("GHYDRA_IDA_DECOMPILE_TIMEOUT_MS", "30000"))
            if per_fn_ms > 0:
                ida_hexrays.set_decompiler_timeout(per_fn_ms)
        except Exception:
            pass
    md5_hex = ""
    ida_base_hex = ""
    try:
        ida_base_hex = hex(int(idaapi.get_imagebase()))
    except Exception:
        ida_base_hex = ""
    try:
        raw_md5 = ida_nalt.retrieve_input_file_md5()
        if isinstance(raw_md5, (bytes, bytearray)):
            md5_hex = raw_md5.hex().lower()
        else:
            md5_hex = str(raw_md5 or "").strip().lower()
        if md5_hex:
            _atomically_write_text(os.path.join(out_dir, ".idalib_md5"), md5_hex)
    except Exception:
        pass
    all_eas = list(idautils.Functions())
    total_functions = len(all_eas)
    selected_entries = []
    if wanted:
        all_entries = [(ea, ida_funcs.get_func_name(ea) or hex(ea), hex(ea)) for ea in all_eas]
        seen_eas = set()
        exact_targets = set()
        for target in wanted:
            t_low = target.lower()
            t_ea = None
            if t_low.startswith("0x"):
                try:
                    t_ea = int(target, 16)
                except ValueError:
                    t_ea = None
            exact_hits = [item for item in all_entries if item[1] == target]
            if not exact_hits:
                exact_hits = [
                    item for item in all_entries
                    if item[2].lower() == t_low or (t_ea is not None and item[0] == t_ea)
                ]
            if exact_hits:
                exact_targets.add(target)
                for item in exact_hits:
                    if item[0] not in seen_eas:
                        seen_eas.add(item[0])
                        selected_entries.append(item)
        for target in wanted:
            if target in exact_targets:
                continue
            t_low = target.lower()
            ci_hits = [item for item in all_entries if item[1].lower() == t_low]
            if len(ci_hits) == 1 and ci_hits[0][0] not in seen_eas:
                seen_eas.add(ci_hits[0][0])
                selected_entries.append(ci_hits[0])
        if max_count >= 0:
            selected_entries = selected_entries[:max_count]
    else:
        for ea in all_eas:
            if max_count >= 0 and len(selected_entries) >= max_count:
                break
            selected_entries.append((ea, ida_funcs.get_func_name(ea) or hex(ea), hex(ea)))

    reserved_stems = (
        "con", "prn", "aux", "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    )
    records = []
    failed = 0
    seen_slugs = set()
    try:
        for _existing in os.listdir(out_dir):
            _low = _existing.lower()
            if _low.endswith(".asm"):
                seen_slugs.add(_low[:-4])
            elif _low.endswith(".c"):
                seen_slugs.add(_low[:-2])
    except OSError:
        pass
    _verify_claim()
    for ea, name, addr_hex in selected_entries:
        max_stem = 120
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "")).strip("._-")
        if not cleaned or cleaned in (".", ".."):
            cleaned = f"fn_{ea:x}"
        if cleaned.split(".", 1)[0].lower() in reserved_stems:
            cleaned = f"fn_{cleaned}"
        if len(cleaned) > max_stem:
            digest8 = hashlib.sha256(name.encode("utf-8", errors="replace")).hexdigest()[:8]
            prefix = cleaned[:max_stem - 9].rstrip("._-") or "fn"
            cleaned = f"{prefix}_{digest8}"
        base_slug = cleaned

        def _with_suffix(stem, suffix):
            room = max(1, max_stem - len(suffix))
            head = stem[:room].rstrip("._-") or "fn"
            return f"{head}{suffix}"

        slug = base_slug
        if slug.lower() in seen_slugs:
            slug = _with_suffix(base_slug, f"_{ea:x}")
            suffix_idx = 1
            while slug.lower() in seen_slugs:
                slug = _with_suffix(base_slug, f"_{suffix_idx}")
                suffix_idx += 1
        seen_slugs.add(slug.lower())
        c_file = f"{slug}.c"
        asm_file = f"{slug}.asm"
        c_ok = False
        if has_hexrays:
            try:
                cfunc = ida_hexrays.decompile(ea)
                if cfunc:
                    _record_attempt(c_file)
                    _atomically_write_text(os.path.join(out_dir, c_file), str(cfunc) + "\n")
                    c_ok = True
            except Exception:
                c_ok = False
        asm_ok = False
        if want_asm:
            try:
                lines = []
                for item_ea in idautils.FuncItems(ea):
                    dis = ida_lines.tag_remove(idaapi.generate_disasm_line(item_ea, 0) or "")
                    lines.append(f"{hex(item_ea)}: {dis}")
                if lines:
                    _record_attempt(asm_file)
                    _atomically_write_text(os.path.join(out_dir, asm_file), "\n".join(lines) + "\n")
                    asm_ok = True
            except Exception:
                asm_ok = False
        if not c_ok or (want_asm and not asm_ok):
            failed += 1
        records.append({
            "addr": addr_hex,
            "name": name,
            "slug": slug,
            "file_c": c_file if c_ok else None,
            "file_asm": asm_file if asm_ok else None,
        })
    _verify_claim()
    _atomically_write_text(
        os.path.join(out_dir, "index.jsonl"),
        "".join(json.dumps(rec) + "\n" for rec in records),
    )
    complete = (not wanted_lower) and (len(records) >= total_functions)
    try:
        _atomically_write_text(
            os.path.join(out_dir, ".idalib_meta.json"),
            json.dumps({
                "md5": md5_hex,
                "image_base": ida_base_hex or None,
                "total_functions": total_functions,
                "complete": complete,
            }),
        )
    except Exception:
        pass
finally:
    idapro.close_database(save=False)
'''


def is_generic_name(name: Any) -> bool:
    """Return True if *name* is empty or an auto-generated placeholder name."""
    text = str(name or "").strip()
    if not text:
        return True
    return bool(_GENERIC_NAME_RE.match(text))


def safe_function_slug(name: str, addr: str = "", max_len: int = MAX_EXPORT_STEM_LEN) -> str:
    """Sanitize and bound a function name into a safe single-segment filename stem."""
    limit = max(16, int(max_len))
    raw_name = str(name or "").strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_name).strip("._-")
    if not cleaned or cleaned in (".", ".."):
        addr_clean = re.sub(r"[^A-Za-z0-9_]+", "_", str(addr or "0").strip()) or "0"
        cleaned = f"fn_{addr_clean}"
    if cleaned.split(".", 1)[0].lower() in WINDOWS_RESERVED_STEMS:
        cleaned = f"fn_{cleaned}"
    if len(cleaned) > limit:
        digest8 = hashlib.sha256((raw_name or cleaned).encode("utf-8", errors="replace")).hexdigest()[:8]
        prefix = cleaned[:limit - 9].rstrip("._-") or "fn"
        cleaned = f"{prefix}_{digest8}"
    return cleaned


def existing_export_stems(filenames: Any) -> set:
    """Lowercase stems of existing ``.c``/``.asm`` filenames.

    Seeding slug allocation with these keeps a new export from overwriting any
    file already on disk — including unowned user files and orphaned artifacts
    of a crashed attempt that no index lists.
    """
    stems: set = set()
    for name in filenames or ():
        low = str(name).lower()
        if low.endswith(".asm"):
            stems.add(low[:-4])
        elif low.endswith(".c"):
            stems.add(low[:-2])
    return stems


def allocate_unique_slug(
    name: str, addr: str, seen_slugs: set, max_len: int = MAX_EXPORT_STEM_LEN
) -> str:
    """Allocate a case-insensitively unique, length-bounded filename stem and record it."""
    limit = max(16, int(max_len))
    base = safe_function_slug(name, addr, max_len=limit)

    def _with_suffix(stem: str, suffix: str) -> str:
        room = max(1, limit - len(suffix))
        head = stem[:room].rstrip("._-") or "fn"
        return f"{head}{suffix}"

    candidate = base
    if candidate.lower() in seen_slugs:
        addr_suffix = re.sub(r"[^0-9a-fA-F]+", "", str(addr or ""))[:24]
        if addr_suffix:
            candidate = _with_suffix(base, f"_{addr_suffix}")
        counter = 1
        while candidate.lower() in seen_slugs:
            candidate = _with_suffix(base, f"_{counter}")
            counter += 1
    seen_slugs.add(candidate.lower())
    return candidate


_NON_IMAGE_SPACES = frozenset({
    "external", "other", "stack", "register", "const", "tbd", "unique", "join", "hash",
    "extern", "abs",
})


def is_image_address_space(space: Optional[str], base_space: Optional[str] = None) -> bool:
    """Return True if *space* belongs to the main image address space rather than an overlay or external space."""
    if space is None:
        return True
    cleaned = str(space).strip()
    if not cleaned or "::" in cleaned:
        return False
    low = cleaned.lower()
    if low in _NON_IMAGE_SPACES:
        return False
    if base_space is not None:
        b_clean = str(base_space).strip()
        if not b_clean or "::" in b_clean or b_clean.lower() in _NON_IMAGE_SPACES:
            return False
        return low == b_clean.lower()
    return low == "ram"


def parse_ea_with_space(value: Any) -> Tuple[Optional[str], Optional[int]]:
    """Parse an image or spaced address into ``(space, offset)``, rejecting negative or malformed values."""
    if isinstance(value, bool):
        return None, None
    if isinstance(value, int):
        return (None, value) if value >= 0 else (None, None)
    text = str(value or "").strip()
    if not text:
        return None, None
    space: Optional[str] = None
    if "::" in text:
        sp, rest = text.split("::", 1)
        space = f"{sp.strip()}::" if sp.strip() else "::"
        text = rest.strip()
    elif ":" in text:
        sp, rest = text.split(":", 1)
        space = sp.strip()
        text = rest.strip()
    if not text or text.startswith(("-", "+")) or "_" in text or any(c.isspace() for c in text):
        return space, None
    low = text.lower()
    if low.startswith(("0b", "0o")):
        return space, None
    if low.startswith("0x"):
        hex_part = text[2:]
        if not hex_part or not re.fullmatch(r"[0-9a-fA-F]+", hex_part):
            return space, None
        return space, int(hex_part, 16)
    if re.fullmatch(r"[0-9a-fA-F]+", text):
        return space, int(text, 16)
    return space, None


def parse_ea(value: Any) -> Optional[int]:
    """Parse an integer, ``0x`` hex string, plain hex string, or ``ram:00401000``."""
    space, offset = parse_ea_with_space(value)
    if offset is None or offset < 0 or not is_image_address_space(space):
        return None
    return offset


def is_valid_md5(value: Any) -> str:
    """Return lowercase 32-char non-zero hex MD5 digest if valid, else empty string."""
    clean = str(value or "").strip().lower()
    if len(clean) != 32 or not re.fullmatch(r"[0-9a-f]+", clean) or set(clean) == {"0"}:
        return ""
    return clean


def normalize_binary_path(path: Any) -> str:
    """Normalize Windows and POSIX executable paths consistently across platforms."""
    raw_text = str(path or "").strip()
    if not raw_text:
        return ""
    text = raw_text.replace("\\", "/")
    text = re.sub(r"^/+([A-Za-z]:)", r"\1", text)
    prefix = "//" if (text.startswith("//") and not text.startswith("///")) else ""
    windows = bool(_PATH_DRIVE_RE.match(text)) or "\\" in raw_text or bool(prefix)
    body = text[2:] if prefix else text
    body = re.sub(r"/+", "/", body)
    if len(body) > 1:
        body = body.rstrip("/")
    normalized = prefix + body
    return normalized.lower() if windows else normalized


def format_endpoint_url(host: str, port: int, *, scheme: str = "http", path: str = "/mcp") -> str:
    """Build a canonical URL from *host* and *port*, bracketing bare IPv6 literals."""
    if isinstance(port, bool):
        raise ValueError("Port cannot be boolean.")
    port_num = int(port)
    if not (1 <= port_num <= 65535):
        raise ValueError(f"Invalid port {port_num}; expected 1-65535.")
    cleaned = str(host or "").strip()
    if not cleaned or any(ch in cleaned for ch in ("/", "\\", "?", "#", "@")) or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in cleaned):
        raise ValueError(f"Invalid IDA host {host!r}.")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned or any(ch in cleaned for ch in ("[", "]")):
        raise ValueError(f"Invalid IDA host {host!r}.")
    authority_host = f"[{cleaned}]" if ":" in cleaned else cleaned
    return f"{scheme}://{authority_host}:{port_num}{path}"


def verify_binary_identity(
    ghidra_info: Dict[str, Any],
    ida_metadata: Dict[str, Any],
    ida_health: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Verify binary identity between Ghidra and IDA by hashes or full normalized path."""
    health = dict(ida_health or {})
    meta = dict(ida_metadata or {})
    ghidra = dict(ghidra_info or {})

    def _first(mapping: Dict[str, Any], *keys: str) -> Any:
        for key in keys:
            val = mapping.get(key)
            if val not in (None, ""):
                return val
        return None

    def _valid_hash(raw: Any, expected_len: int) -> str:
        clean = str(raw or "").strip().lower()
        if len(clean) != expected_len or not re.fullmatch(r"[0-9a-f]+", clean):
            return ""
        if set(clean) == {"0"}:
            return ""
        return clean

    def _hash_match(g_hash: Any, i_hash: Any, expected_len: int) -> Optional[bool]:
        g_clean = _valid_hash(g_hash, expected_len)
        i_clean = _valid_hash(i_hash, expected_len)
        if g_clean and i_clean:
            return g_clean == i_clean
        return None

    md5_check = _hash_match(
        _first(ghidra, "md5", "executableMD5", "executableMd5"),
        _first(meta, "md5"),
        32,
    )
    sha256_check = _hash_match(
        _first(ghidra, "sha256", "executableSHA256", "executableSha256"),
        _first(meta, "sha256"),
        64,
    )
    if md5_check is False or sha256_check is False:
        return {
            "ok": False,
            "code": "IDA_NOT_SAME_BINARY",
            "message": "IDA binary hash does not match the active Ghidra program.",
        }

    def _is_full_path(norm: str) -> bool:
        return bool(norm) and (norm.startswith("/") or bool(_PATH_DRIVE_RE.match(norm)))

    matched_by = ""
    if md5_check is True:
        matched_by = "md5"
    elif sha256_check is True:
        matched_by = "sha256"
    else:
        g_path = _first(ghidra, "executablePath", "executable_path", "location", "path")
        i_path = _first(meta, "path") or _first(health, "input_path")
        g_norm = normalize_binary_path(g_path) if g_path else ""
        i_norm = normalize_binary_path(i_path) if i_path else ""
        if not (_is_full_path(g_norm) and _is_full_path(i_norm)) or g_norm != i_norm:
            return {
                "ok": False,
                "code": "IDA_NOT_SAME_BINARY",
                "message": (
                    f"IDA binary ({i_path or 'unknown'}) does not match "
                    f"active Ghidra program ({g_path or 'unknown'})."
                ),
            }
        matched_by = "path"

    g_base_raw = _first(ghidra, "imageBase", "image_base")
    i_base_raw = _first(meta, "base")
    if i_base_raw is None:
        i_base_raw = _first(health, "imagebase")
    if g_base_raw is None or i_base_raw is None:
        return {
            "ok": False,
            "code": "IDA_ERROR",
            "message": "Missing image base on Ghidra or IDA metadata; cannot correlate addresses.",
        }

    g_space, g_base = parse_ea_with_space(g_base_raw)
    i_space, i_base = parse_ea_with_space(i_base_raw)
    if (
        g_base is None or i_base is None
        or g_base < 0 or i_base < 0
        or (g_space is not None and (not g_space or "::" in g_space or g_space.lower() in _NON_IMAGE_SPACES))
        or (i_space is not None and (not i_space or "::" in i_space or i_space.lower() in _NON_IMAGE_SPACES))
    ):
        return {
            "ok": False,
            "code": "IDA_ERROR",
            "message": "Invalid image base on Ghidra or IDA metadata; cannot correlate addresses.",
        }
    return {
        "ok": True,
        "matched_by": matched_by,
        "ghidra_base": g_base,
        "ida_base": i_base,
        "ghidra_base_space": g_space,
        "ida_base_space": i_space,
    }


def render_export_readme(
    source_binary: str,
    md5: str,
    backend: str,
    records: List[Dict[str, Any]],
    failed: int,
) -> str:
    """Render Markdown summary table for a completed IDA export bundle."""
    base_name = str(source_binary or "").replace("\\", "/").rsplit("/", 1)[-1] or "database"
    lines = [
        f"# IDA Export — {base_name}",
        "",
        f"- Binary: `{source_binary}`",
        f"- MD5: `{md5 or 'unknown'}`",
        f"- Backend: `{backend}`",
        f"- Exported functions: `{len(records)}` (failed decompile: `{failed}`)",
        "",
        "| Address | Name | C | ASM |",
        "| --- | --- | --- | --- |",
    ]
    for rec in records[:200]:
        lines.append(
            f"| `{rec.get('addr')}` | `{rec.get('name')}` | "
            f"`{rec.get('file_c') or '-'}` | `{rec.get('file_asm') or '-'}` |"
        )
    return "\n".join(lines) + "\n"


def tally_ida_mutations(
    kind: str,
    payload: Any,
    expected: int,
    *,
    truncated: bool = False,
) -> Tuple[List[Dict[str, Any]], int, int]:
    """Count per-item applied and failed IDA mutation results from an MCP response payload.

    When ``truncated`` is True (or ``payload.get("truncated")`` is truthy), missing preview items
    are never assumed to have succeeded: ``rename`` reconciles ``func`` previews against
    ``summary`` and marks unaccounted items as failed, while list payloads treat missing items as
    failed.
    """
    outcomes: List[Dict[str, Any]] = []
    applied = 0
    failed = 0
    exp = max(0, int(expected))
    is_truncated = bool(truncated) or (isinstance(payload, dict) and bool(payload.get("truncated")))

    def _unwrap(data: Any) -> Tuple[List[Dict[str, Any]], bool]:
        if isinstance(data, list):
            return [i for i in data if isinstance(i, dict)], False
        if isinstance(data, dict):
            nested_trunc = bool(data.get("truncated"))
            for key in ("result", "data"):
                val = data.get(key)
                if isinstance(val, list):
                    return [i for i in val if isinstance(i, dict)], nested_trunc
                if isinstance(val, dict):
                    val_trunc = nested_trunc or bool(val.get("truncated"))
                    inner = val.get("data") if isinstance(val.get("data"), list) else val.get("result")
                    if isinstance(inner, list):
                        return [i for i in inner if isinstance(i, dict)], val_trunc
        return [], False

    if kind == "rename":
        data = payload if isinstance(payload, dict) else {}
        if "func" not in data and "summary" not in data and isinstance(data.get("result"), dict):
            data = data["result"]
            is_truncated = is_truncated or bool(data.get("truncated"))
        entries = data.get("func") if isinstance(data.get("func"), list) else []
        dict_entries = [e for e in entries if isinstance(e, dict)]
        summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
        failed_raw = summary.get("failed")
        summary_failed = None
        if failed_raw is not None and not isinstance(failed_raw, bool):
            try:
                summary_failed = max(0, int(failed_raw))
            except (TypeError, ValueError):
                summary_failed = None
        ok_raw = summary.get("ok")
        summary_ok = None
        if ok_raw is not None and not isinstance(ok_raw, bool):
            try:
                summary_ok = max(0, int(ok_raw))
            except (TypeError, ValueError):
                summary_ok = None

        item_ok = 0
        item_fail = 0
        for entry in dict_entries:
            outcomes.append(entry)
            if entry.get("error") or entry.get("ok") is False:
                item_fail += 1
            else:
                item_ok += 1

        if dict_entries:
            failed = max(item_fail, summary_failed or 0)
            if summary_ok is not None:
                applied = summary_ok if is_truncated else max(item_ok, summary_ok)
            elif is_truncated:
                applied = item_ok
                if summary_failed is None:
                    failed = max(item_fail, max(0, exp - item_ok))
            else:
                applied = item_ok
            if exp > 0 and (applied + failed) > exp:
                applied = max(0, exp - failed)
            elif exp > 0 and (applied + failed) < exp:
                failed += exp - (applied + failed)
            if failed > item_fail:
                outcomes.append({
                    "addr": "?",
                    "ok": False,
                    "error": (
                        f"Mutation response truncated; {failed - item_fail} rename failure(s) or unverified item(s) omitted from preview"
                        if is_truncated
                        else f"Mutation response omitted {failed - item_fail} rename failure(s) from item entries"
                    ),
                })
            return outcomes, applied, failed

        if summary_ok is not None or summary_failed is not None:
            failed = summary_failed or 0
            if summary_ok is not None:
                applied = summary_ok
            else:
                applied = 0 if is_truncated else max(0, exp - failed)
            if exp > 0 and (applied + failed) < exp:
                failed += exp - (applied + failed)
            if exp > 0 and (applied + failed) > exp:
                applied = max(0, exp - failed)
            if failed > 0:
                outcomes.append({
                    "addr": "?",
                    "ok": False,
                    "error": (
                        f"Mutation response truncated; {failed} rename failure(s) or unverified item(s) omitted from preview"
                        if is_truncated
                        else f"Mutation summary reported {failed} rename failure(s) or unverified item(s)"
                    ),
                })
            return outcomes, applied, failed

        explicit_empty_rename = (
            isinstance(data.get("func"), list) and len(data.get("func") or []) == 0
        ) or (isinstance(payload, list) and len(payload) == 0)
        if is_truncated or (explicit_empty_rename and exp > 0):
            if exp > 0:
                outcomes.append({
                    "addr": "?",
                    "ok": False,
                    "error": (
                        f"Mutation response truncated; {exp} rename outcome(s) unverified"
                        if is_truncated
                        else f"Mutation response returned an empty batch; {exp} rename outcome(s) unverified"
                    ),
                })
            return outcomes, 0, exp
        return outcomes, exp, 0

    entries, nested_trunc = _unwrap(payload)
    is_truncated = is_truncated or nested_trunc
    if entries:
        for entry in entries:
            outcomes.append(entry)
            if entry.get("error") or entry.get("ok") is False:
                failed += 1
            else:
                applied += 1
        if (applied + failed) < exp:
            unresolved = exp - (applied + failed)
            failed += unresolved
            outcomes.append({
                "addr": "?",
                "ok": False,
                "error": (
                    f"Mutation response truncated; {unresolved} {kind} outcome(s) unverified"
                    if is_truncated
                    else f"Mutation response incomplete; {unresolved} {kind} outcome(s) missing"
                ),
            })
        return outcomes, applied, failed

    raw_res_obj = payload.get("result") if isinstance(payload, dict) else None
    explicit_empty_list = isinstance(payload, list) or (
        isinstance(payload, dict)
        and (
            isinstance(raw_res_obj, list)
            or isinstance(payload.get("data"), list)
            or (
                isinstance(raw_res_obj, dict)
                and (isinstance(raw_res_obj.get("data"), list) or isinstance(raw_res_obj.get("result"), list))
            )
        )
    )
    if is_truncated or (explicit_empty_list and exp > 0):
        if exp > 0:
            outcomes.append({
                "addr": "?",
                "ok": False,
                "error": (
                    f"Mutation response truncated; {exp} {kind} outcome(s) unverified"
                    if is_truncated
                    else f"Mutation response returned an empty batch; {exp} {kind} outcome(s) unverified"
                ),
            })
        return outcomes, 0, exp

    return outcomes, exp, 0


def matched_pairs(
    ghidra_functions: List[Dict[str, Any]],
    ida_functions: List[Dict[str, Any]],
    ghidra_base: Any,
    ida_base: Any,
) -> List[Dict[str, Any]]:
    """Pair Ghidra and IDA function records aligned by identical image-space RVA."""
    g_base_space, g_base = parse_ea_with_space(ghidra_base)
    i_base_space, i_base = parse_ea_with_space(ida_base)
    if (
        g_base is None or i_base is None
        or g_base < 0 or i_base < 0
        or (g_base_space is not None and (not g_base_space or "::" in g_base_space or g_base_space.lower() in _NON_IMAGE_SPACES))
        or (i_base_space is not None and (not i_base_space or "::" in i_base_space or i_base_space.lower() in _NON_IMAGE_SPACES))
    ):
        raise ValueError("Both ghidra_base and ida_base must be valid addresses.")

    g_by_rva: Dict[int, Dict[str, Any]] = {}
    g_dups: set = set()
    for item in ghidra_functions or []:
        if not isinstance(item, dict) or item.get("isExternal") is True:
            continue
        f_space, ea = parse_ea_with_space(item.get("address"))
        if ea is None or ea < 0 or not is_image_address_space(f_space, g_base_space):
            continue
        rva = ea - g_base
        if rva < 0 or (i_base + rva) < 0:
            continue
        if rva in g_dups:
            continue
        if rva in g_by_rva:
            g_by_rva.pop(rva, None)
            g_dups.add(rva)
            continue
        g_by_rva[rva] = item

    i_by_rva: Dict[int, Dict[str, Any]] = {}
    i_dups: set = set()
    for item in ida_functions or []:
        if not isinstance(item, dict):
            continue
        raw_addr = item.get("addr") if item.get("addr") is not None else item.get("address")
        i_space, ea = parse_ea_with_space(raw_addr)
        if ea is None or ea < 0 or not is_image_address_space(i_space, i_base_space):
            continue
        rva = ea - i_base
        if rva < 0 or (g_base + rva) < 0:
            continue
        if rva in i_dups:
            continue
        if rva in i_by_rva:
            i_by_rva.pop(rva, None)
            i_dups.add(rva)
            continue
        i_by_rva[rva] = item

    def _fmt_addr(ea_val: int, space_name: Optional[str]) -> str:
        if space_name and space_name.lower() != "ram":
            return f"{space_name}:{ea_val:x}"
        return hex(ea_val)

    pairs: List[Dict[str, Any]] = []
    for rva in sorted(set(g_by_rva) & set(i_by_rva)):
        pairs.append({
            "rva": rva,
            "ghidra_addr": _fmt_addr(g_base + rva, g_base_space),
            "ida_addr": _fmt_addr(i_base + rva, i_base_space),
            "ghidra": g_by_rva[rva],
            "ida": i_by_rva[rva],
        })
    return pairs


def extract_disasm_entry_comment(payload: Any) -> str:
    """Extract entry-point comment text from an ``ida-pro-mcp`` ``disasm`` response."""
    if not isinstance(payload, dict):
        return ""
    if "comment" not in payload and "asm" not in payload and "lines" not in payload and isinstance(payload.get("result"), dict):
        payload = payload["result"]
    asm_obj = payload.get("asm")
    top_cmt = str(payload.get("comment") or "").strip()
    if top_cmt:
        return top_cmt
    if isinstance(asm_obj, dict):
        asm_cmt = str(asm_obj.get("comment") or "").strip()
        if asm_cmt:
            return asm_cmt
    if isinstance(asm_obj, dict) and asm_obj.get("lines") is not None:
        lines = asm_obj.get("lines")
    else:
        lines = payload.get("lines")
    if isinstance(lines, list) and lines:
        first = lines[0]
        if isinstance(first, dict):
            notes: List[str] = []
            seen_notes = set()
            single = str(first.get("comment") or "").strip()
            if single:
                seen_notes.add(single)
                notes.append(single)
            cmts = first.get("comments")
            if isinstance(cmts, str):
                cmts = [cmts]
            if isinstance(cmts, (list, tuple)):
                for item in cmts:
                    txt = str(item or "").strip()
                    if txt and txt not in seen_notes:
                        seen_notes.add(txt)
                        notes.append(txt)
            if notes:
                return "\n".join(notes)
        elif isinstance(first, str) and ";" in first:
            inline_cmt = first.split(";", 1)[1].strip()
            if inline_cmt:
                return inline_cmt
    return ""


def next_disasm_offset(payload: Any, current_offset: int) -> Optional[int]:
    """Return the next disassembly instruction offset when paginated, else None."""
    if not isinstance(payload, dict):
        return None
    asm_obj = payload.get("asm") if isinstance(payload.get("asm"), dict) else {}
    cursor = payload.get("cursor")
    if not isinstance(cursor, dict) and isinstance(asm_obj.get("cursor"), dict):
        cursor = asm_obj.get("cursor")
    if isinstance(cursor, dict):
        if cursor.get("done") is True or cursor.get("cancelled") is True:
            return None
        nxt = cursor.get("next")
    else:
        nxt = None
    if nxt is None:
        nxt = payload.get("next_offset")
    if nxt is None:
        nxt = asm_obj.get("next_offset")
    if nxt is None or isinstance(nxt, bool):
        return None
    try:
        nxt_int = int(nxt)
    except (TypeError, ValueError):
        return None
    return nxt_int if nxt_int > int(current_offset) else None


def cursor_incomplete(payload: Any, current_offset: int) -> bool:
    """Return True when a page cursor reports cancellation, done=False, more=True without next, or a stalled next offset."""
    if not isinstance(payload, dict):
        return False
    asm_obj = payload.get("asm") if isinstance(payload.get("asm"), dict) else {}
    cursor = payload.get("cursor")
    if not isinstance(cursor, dict) and isinstance(asm_obj.get("cursor"), dict):
        cursor = asm_obj.get("cursor")
    if isinstance(cursor, dict):
        if cursor.get("cancelled") is True:
            return True
        if cursor.get("done") is True:
            return False
        if cursor.get("done") is False:
            return True
        if "next" in cursor and cursor.get("next") is not None:
            raw_next = cursor.get("next")
            if isinstance(raw_next, bool):
                return True
            try:
                if int(raw_next) <= int(current_offset):
                    return True
            except (TypeError, ValueError):
                return True
            return False
        if cursor.get("more") is True:
            return True
    if payload.get("more") is True or asm_obj.get("more") is True:
        if next_disasm_offset(payload, current_offset) is None:
            return True
    raw_no = payload.get("next_offset")
    if raw_no is None:
        raw_no = asm_obj.get("next_offset")
    if raw_no is not None:
        if isinstance(raw_no, bool):
            return True
        try:
            if int(raw_no) <= int(current_offset):
                return True
        except (TypeError, ValueError):
            return True
    return False


def disasm_comment_hydration_incomplete(payload: Any) -> bool:
    """Return True when a ``disasm`` hydration payload cannot confirm whether an entry comment exists."""
    if not isinstance(payload, dict):
        return True
    if payload.get("truncated") or payload.get("error"):
        return True
    if "comment" not in payload and "asm" not in payload and "lines" not in payload and isinstance(payload.get("result"), dict):
        payload = payload["result"]
        if payload.get("truncated") or payload.get("error"):
            return True
    asm_obj = payload.get("asm")
    if isinstance(asm_obj, dict):
        if asm_obj.get("truncated") or asm_obj.get("error"):
            return True
        asm_cursor = asm_obj.get("cursor")
        if isinstance(asm_cursor, dict) and asm_cursor.get("cancelled") is True:
            return True
    cursor = payload.get("cursor")
    if isinstance(cursor, dict) and cursor.get("cancelled") is True:
        return True
    if payload.get("comment") is not None and str(payload.get("comment") or "").strip():
        return False
    if isinstance(asm_obj, dict) and asm_obj.get("comment") is not None and str(asm_obj.get("comment") or "").strip():
        return False
    if isinstance(asm_obj, dict) and asm_obj.get("lines") is not None:
        lines = asm_obj.get("lines")
    else:
        lines = payload.get("lines")
    if isinstance(lines, list) and len(lines) > 0:
        first = lines[0]
        if isinstance(first, dict):
            return bool(first.get("error") or first.get("truncated"))
        if isinstance(first, str):
            return not bool(first.strip())
    return payload.get("comment") is None


def normalize_page_payload(payload: Any, *, item_key: str = "data") -> Dict[str, Any]:
    """Normalize single-query ida-pro-mcp page envelopes to a single page dict."""
    def _is_page_dict(obj: Any) -> bool:
        if not isinstance(obj, dict):
            return False
        if isinstance(obj.get(item_key), list) or isinstance(obj.get("data"), list):
            return True
        if ("addr" not in obj and "address" not in obj) and any(
            obj.get(k) is not None for k in ("next_offset", "cursor", "total", "more", "truncated")
        ):
            return True
        if obj.get("error") and "addr" not in obj and "address" not in obj and "name" not in obj:
            return True
        return False

    raw = payload
    outer_meta: Dict[str, Any] = {}
    if isinstance(raw, dict) and "result" in raw and item_key not in raw and not isinstance(raw.get("data"), list):
        for key in ("error", "truncated", "cursor", "next_offset", "total", "more", "download_url"):
            if key in raw and raw[key] is not None:
                outer_meta[key] = raw[key]
        raw = raw.get("result")

    if isinstance(raw, list):
        dict_items = [item for item in raw if isinstance(item, dict)]
        if not dict_items:
            page: Dict[str, Any] = {item_key: []}
        elif _is_page_dict(dict_items[0]):
            page = dict(dict_items[0])
        else:
            page = {item_key: dict_items}
    elif isinstance(raw, dict):
        page = dict(raw)
    else:
        page = {}

    for key, value in outer_meta.items():
        if key == "truncated":
            if value:
                page["truncated"] = True
        elif key not in page or page.get(key) is None:
            page[key] = value
    return page


def export_session_matches(
    state: Dict[str, Any],
    *,
    idb_path: str = "",
    image_base: Any = None,
    allow_unrequested_base: bool = False,
) -> bool:
    """Return True when a cached export belongs to the same IDB and image base.

    Two IDBs over one input binary share that binary's MD5 but describe different
    addresses. A bundle written before these fields existed has no recorded
    identity, so it is refused whenever the caller can supply one instead of
    being silently reused across databases.
    """
    if not isinstance(state, dict):
        return False
    want_idb = normalize_binary_path(idb_path)
    want_space, want_ea = parse_ea_with_space(image_base)
    rec_idb = normalize_binary_path(state.get("idb_path"))
    rec_space, rec_ea = parse_ea_with_space(state.get("image_base"))
    if want_idb or rec_idb:
        if want_idb != rec_idb:
            return False
    want_has_base = want_ea is not None or (want_space is not None)
    rec_has_base = rec_ea is not None or (rec_space is not None)
    if not want_has_base and allow_unrequested_base:
        return True
    if want_has_base or rec_has_base:
        if want_ea != rec_ea:
            return False
        want_sp_norm = "" if (want_space is None or want_space.lower() == "ram") else want_space.lower()
        rec_sp_norm = "" if (rec_space is None or rec_space.lower() == "ram") else rec_space.lower()
        if want_sp_norm != rec_sp_norm:
            return False
    return True


def export_covers(
    state: Dict[str, Any],
    functions: Optional[List[str]],
    *,
    max_functions: Optional[int] = None,
    include_disasm: bool = False,
) -> bool:
    """Return True if an existing complete export satisfies *functions*, *max_functions*, and *include_disasm*."""
    if state.get("c_complete") is False:
        return False
    if include_disasm and not bool(state.get("include_disasm", False)):
        return False

    wanted = [str(f).strip() for f in (functions or []) if str(f).strip()]
    if wanted:
        available_names = {str(entry or "").strip() for entry in (state.get("names") or []) if str(entry or "").strip()}
        available_addrs = set()
        for entry in (state.get("addrs") or []):
            text = str(entry or "").strip()
            if not text:
                continue
            available_addrs.add(text.lower())
            ea = parse_ea(text)
            if ea is not None:
                available_addrs.add(hex(ea))
        for w in wanted:
            if w in available_names or w.lower() in available_addrs:
                continue
            w_ea = parse_ea(w) if (w.lower().startswith("0x") or ":" in w) else None
            if w_ea is not None and hex(w_ea) in available_addrs:
                continue
            return False
        return True

    if state.get("filtered"):
        return False

    if max_functions is None or isinstance(max_functions, bool):
        return bool(state.get("complete"))
    try:
        req_max = int(max_functions)
    except (TypeError, ValueError):
        return False
    if req_max < 0:
        return bool(state.get("complete"))
    if state.get("complete"):
        return True
    cached_max = state.get("max_functions")
    if cached_max is None or isinstance(cached_max, bool):
        return False
    cached_count = state.get("functions")
    if cached_count is None or isinstance(cached_count, bool):
        return False
    try:
        return int(cached_max) >= req_max and int(cached_count) >= req_max
    except (TypeError, ValueError):
        return False


def select_filtered_functions(
    candidates: List[Dict[str, Any]],
    wanted: List[str],
    limit: int,
) -> List[Dict[str, Any]]:
    """Select up to *limit* matching functions, preferring exact names/addresses over case-insensitive fallbacks."""
    cap = max(0, int(limit))
    if cap == 0:
        return []
    targets = [str(w).strip() for w in (wanted or []) if str(w).strip()]
    rows = [fn for fn in (candidates or []) if isinstance(fn, dict)]
    if not targets:
        return rows[:cap]

    def _fn_key(fn: Dict[str, Any]) -> str:
        addr = str(fn.get("addr") or fn.get("address") or "").strip().lower()
        return addr or str(fn.get("name") or "").strip().lower()

    pool: List[Dict[str, Any]] = []
    pool_keys: set = set()
    for fn in rows:
        key = _fn_key(fn)
        if key and key in pool_keys:
            continue
        if key:
            pool_keys.add(key)
        pool.append(fn)

    selected: List[Dict[str, Any]] = []
    seen_keys: set = set()
    exact_targets: set = set()

    for target in targets:
        t_low = target.lower()
        t_ea = parse_ea(target) if (t_low.startswith("0x") or ":" in target) else None
        exact_hits = [fn for fn in pool if str(fn.get("name") or "").strip() == target]
        if not exact_hits:
            for fn in pool:
                r_addr = str(fn.get("addr") or fn.get("address") or "").strip()
                if not r_addr:
                    continue
                if r_addr.lower() == t_low:
                    exact_hits.append(fn)
                    continue
                if t_ea is not None:
                    r_ea = parse_ea(r_addr)
                    if r_ea is not None and r_ea == t_ea:
                        exact_hits.append(fn)
        if exact_hits:
            exact_targets.add(target)
            for fn in exact_hits:
                key = _fn_key(fn)
                if key and key in seen_keys:
                    continue
                if key:
                    seen_keys.add(key)
                selected.append(fn)

    for target in targets:
        if target in exact_targets:
            continue
        t_low = target.lower()
        ci_hits = [fn for fn in pool if str(fn.get("name") or "").strip().lower() == t_low]
        if len(ci_hits) == 1:
            fn = ci_hits[0]
            key = _fn_key(fn)
            if not key or key not in seen_keys:
                if key:
                    seen_keys.add(key)
                selected.append(fn)

    return selected[:cap]


def resolve_export_record(
    records: List[Dict[str, Any]], query: str
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Resolve an export record preferring exact name/address before case-insensitive fallback."""
    wanted = str(query or "").strip()
    if not wanted:
        return None, []
    wanted_lower = wanted.lower()
    wanted_ea = parse_ea(wanted) if (wanted_lower.startswith("0x") or ":" in wanted) else None
    rows = [rec for rec in (records or []) if isinstance(rec, dict)]

    exact_name = [rec for rec in rows if str(rec.get("name") or "") == wanted]
    if len(exact_name) == 1:
        return exact_name[0], []
    if len(exact_name) > 1:
        return None, exact_name

    exact_addr = []
    for rec in rows:
        r_addr = str(rec.get("addr") or "").strip()
        if not r_addr:
            continue
        if r_addr.lower() == wanted_lower:
            exact_addr.append(rec)
            continue
        if wanted_ea is not None:
            r_ea = parse_ea(r_addr)
            if r_ea is not None and r_ea == wanted_ea:
                exact_addr.append(rec)
    if len(exact_addr) == 1:
        return exact_addr[0], []
    if len(exact_addr) > 1:
        return None, exact_addr

    ci_name = [rec for rec in rows if str(rec.get("name") or "").lower() == wanted_lower]
    if len(ci_name) == 1:
        return ci_name[0], []
    if len(ci_name) > 1:
        return None, ci_name

    exact_slug = [rec for rec in rows if str(rec.get("slug") or "") == wanted]
    if len(exact_slug) == 1:
        return exact_slug[0], []
    if len(exact_slug) > 1:
        return None, exact_slug

    ci_slug = [rec for rec in rows if str(rec.get("slug") or "").lower() == wanted_lower]
    if len(ci_slug) == 1:
        return ci_slug[0], []
    if len(ci_slug) > 1:
        return None, ci_slug
    return None, []


def plan_sync(
    direction: str,
    ghidra_functions: List[Dict[str, Any]],
    ida_functions: List[Dict[str, Any]],
    ghidra_base: Any,
    ida_base: Any,
    *,
    include_comments: bool = True,
    include_signatures: bool = False,
    overwrite_named: bool = False,
) -> Dict[str, Any]:
    """Build a non-mutating RVA-aligned rename, comment, and signature sync plan."""
    if direction not in SYNC_DIRECTIONS:
        raise ValueError(
            f"Unsupported sync direction {direction!r}; expected one of {SYNC_DIRECTIONS}."
        )
    g_base_space, g_base = parse_ea_with_space(ghidra_base)
    i_base_space, i_base = parse_ea_with_space(ida_base)
    if (
        g_base is None or i_base is None
        or g_base < 0 or i_base < 0
        or (g_base_space is not None and (not g_base_space or "::" in g_base_space or g_base_space.lower() in _NON_IMAGE_SPACES))
        or (i_base_space is not None and (not i_base_space or "::" in i_base_space or i_base_space.lower() in _NON_IMAGE_SPACES))
    ):
        raise ValueError("Both ghidra_base and ida_base must be valid addresses.")

    pairs = matched_pairs(ghidra_functions, ida_functions, ghidra_base, ida_base)
    renames: List[Dict[str, Any]] = []
    comments: List[Dict[str, Any]] = []
    signatures: List[Dict[str, Any]] = []
    conflicts: List[Dict[str, Any]] = []

    for pair in pairs:
        rva = pair["rva"]
        g_fn = pair["ghidra"]
        i_fn = pair["ida"]
        ghidra_addr = pair["ghidra_addr"]
        ida_addr = pair["ida_addr"]

        g_name = str(g_fn.get("name") or "").strip()
        i_name = str(i_fn.get("name") or "").strip()
        g_cmt = str(g_fn.get("comment") or g_fn.get("plateComment") or "").strip()
        i_cmt = str(i_fn.get("comment") or "").strip()
        g_sig = str(g_fn.get("signature") or "").strip()
        i_sig = str(i_fn.get("signature") or i_fn.get("prototype") or i_fn.get("type") or "").strip()
        g_cmt_unknown = bool(g_fn.get("_comment_unknown"))
        i_cmt_unknown = bool(i_fn.get("_comment_unknown"))
        g_sig_unknown = bool(g_fn.get("_signature_unknown"))
        i_sig_unknown = bool(i_fn.get("_signature_unknown"))

        if direction == "ghidra-to-ida":
            src_name, dst_name = g_name, i_name
            src_cmt, dst_cmt = g_cmt, i_cmt
            src_sig, dst_sig = g_sig, i_sig
            dst_cmt_unknown, dst_sig_unknown = i_cmt_unknown, i_sig_unknown
            src_addr, dst_addr = ghidra_addr, ida_addr
        else:
            src_name, dst_name = i_name, g_name
            src_cmt, dst_cmt = i_cmt, g_cmt
            src_sig, dst_sig = i_sig, g_sig
            dst_cmt_unknown, dst_sig_unknown = g_cmt_unknown, g_sig_unknown
            src_addr, dst_addr = ida_addr, ghidra_addr

        if not is_generic_name(src_name) and src_name != dst_name:
            if overwrite_named or is_generic_name(dst_name):
                renames.append({
                    "rva": hex(rva),
                    "source_addr": src_addr,
                    "target_addr": dst_addr,
                    "old_name": dst_name,
                    "new_name": src_name,
                })
            else:
                conflicts.append({
                    "kind": "name",
                    "rva": hex(rva),
                    "ghidra_addr": ghidra_addr,
                    "ida_addr": ida_addr,
                    "ghidra_name": g_name,
                    "ida_name": i_name,
                })

        if include_comments and src_cmt and src_cmt != dst_cmt:
            if dst_cmt_unknown and not overwrite_named:
                conflicts.append({
                    "kind": "comment",
                    "reason": "destination_unhydrated",
                    "rva": hex(rva),
                    "ghidra_addr": ghidra_addr,
                    "ida_addr": ida_addr,
                    "ghidra_comment": g_cmt,
                    "ida_comment": i_cmt,
                })
            elif overwrite_named or not dst_cmt:
                comments.append({
                    "rva": hex(rva),
                    "source_addr": src_addr,
                    "target_addr": dst_addr,
                    "comment": src_cmt,
                })
            else:
                conflicts.append({
                    "kind": "comment",
                    "rva": hex(rva),
                    "ghidra_addr": ghidra_addr,
                    "ida_addr": ida_addr,
                    "ghidra_comment": g_cmt,
                    "ida_comment": i_cmt,
                })

        if include_signatures and src_sig and src_sig != dst_sig:
            if dst_sig_unknown and not overwrite_named:
                conflicts.append({
                    "kind": "signature",
                    "reason": "destination_unhydrated",
                    "rva": hex(rva),
                    "ghidra_addr": ghidra_addr,
                    "ida_addr": ida_addr,
                    "ghidra_signature": g_sig,
                    "ida_signature": i_sig,
                })
            elif overwrite_named or not dst_sig:
                signatures.append({
                    "rva": hex(rva),
                    "source_addr": src_addr,
                    "target_addr": dst_addr,
                    "signature": src_sig,
                })
            else:
                conflicts.append({
                    "kind": "signature",
                    "rva": hex(rva),
                    "ghidra_addr": ghidra_addr,
                    "ida_addr": ida_addr,
                    "ghidra_signature": g_sig,
                    "ida_signature": i_sig,
                })

    return {
        "direction": direction,
        "ghidra_image_base": hex(g_base),
        "ida_image_base": hex(i_base),
        "delta": hex(g_base - i_base),
        "matched_functions": len(pairs),
        "renames": renames,
        "comments": comments,
        "signatures": signatures,
        "conflicts": conflicts,
        "summary": {
            "matched_functions": len(pairs),
            "renames": len(renames),
            "comments": len(comments),
            "signatures": len(signatures),
            "conflicts": len(conflicts),
        },
    }
