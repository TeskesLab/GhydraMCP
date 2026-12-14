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
import hashlib, json, os, sys
target, out_dir, funcs_json, max_fns, include_disasm = sys.argv[1:6]
claim_token = sys.argv[6] if len(sys.argv) > 6 else ""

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
    md5_hex = ""
    try:
        raw_md5 = ida_nalt.retrieve_input_file_md5()
        if isinstance(raw_md5, (bytes, bytearray)):
            md5_hex = raw_md5.hex().lower()
        else:
            md5_hex = str(raw_md5 or "").strip().lower()
        if md5_hex:
            with open(os.path.join(out_dir, ".idalib_md5"), "w", encoding="utf-8") as mf:
                mf.write(md5_hex)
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
    _verify_claim()
    for ea, name, addr_hex in selected_entries:
        max_stem = 120
        cleaned = "".join(
            c if ("A" <= c <= "Z" or "a" <= c <= "z" or "0" <= c <= "9" or c in "._-") else "_"
            for c in name
        ).strip("._-")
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
                    with open(os.path.join(out_dir, c_file), "w", encoding="utf-8") as fh:
                        fh.write(str(cfunc) + "\n")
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
                    with open(os.path.join(out_dir, asm_file), "w", encoding="utf-8") as fh:
                        fh.write("\n".join(lines) + "\n")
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
    with open(os.path.join(out_dir, "index.jsonl"), "w", encoding="utf-8") as ih:
        for rec in records:
            ih.write(json.dumps(rec) + "\n")
    complete = (not wanted_lower) and (len(records) >= total_functions)
    try:
        with open(os.path.join(out_dir, ".idalib_meta.json"), "w", encoding="utf-8") as mf:
            json.dump({"md5": md5_hex, "total_functions": total_functions, "complete": complete}, mf)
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


def parse_ea(value: Any) -> Optional[int]:
    """Parse an integer, ``0x`` hex string, plain hex string, or ``ram:00401000``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    if not text:
        return None
    if ":" in text:
        text = text.split(":", 1)[1].strip()
    if not text:
        return None
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text, 16)
    except ValueError:
        try:
            return int(text, 0)
        except ValueError:
            return None


def normalize_binary_path(path: Any) -> str:
    """Normalize Windows and POSIX executable paths consistently across platforms."""
    raw_text = str(path or "").strip()
    if not raw_text:
        return ""
    text = raw_text.replace("\\", "/")
    text = re.sub(r"^/+([A-Za-z]:)", r"\1", text)
    windows = bool(_PATH_DRIVE_RE.match(text)) or "\\" in raw_text
    prefix = "//" if (text.startswith("//") and not text.startswith("///")) else ""
    body = text[2:] if prefix else text
    body = re.sub(r"/+", "/", body)
    if len(body) > 1:
        body = body.rstrip("/")
    normalized = prefix + body
    return normalized.lower() if windows else normalized


def format_endpoint_url(host: str, port: int, *, scheme: str = "http", path: str = "/mcp") -> str:
    """Build a canonical URL from *host* and *port*, bracketing bare IPv6 literals."""
    cleaned = str(host or "").strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    authority_host = f"[{cleaned}]" if ":" in cleaned else cleaned
    return f"{scheme}://{authority_host}:{int(port)}{path}"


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

    def _hash_match(g_hash: Any, i_hash: Any) -> Optional[bool]:
        g_clean = str(g_hash or "").strip().lower()
        i_clean = str(i_hash or "").strip().lower()
        if g_clean and i_clean:
            return g_clean == i_clean
        return None

    md5_check = _hash_match(
        _first(ghidra, "md5", "executableMD5", "executableMd5"),
        _first(meta, "md5"),
    )
    sha256_check = _hash_match(
        _first(ghidra, "sha256", "executableSHA256", "executableSha256"),
        _first(meta, "sha256"),
    )
    if md5_check is False or sha256_check is False:
        return {
            "ok": False,
            "code": "IDA_NOT_SAME_BINARY",
            "message": "IDA binary hash does not match the active Ghidra program.",
        }

    matched_by = ""
    if md5_check is True:
        matched_by = "md5"
    elif sha256_check is True:
        matched_by = "sha256"
    else:
        g_path = _first(ghidra, "executablePath", "executable_path", "location", "path", "name", "programName")
        i_path = _first(meta, "path") or _first(health, "input_path", "module", "idb_path")
        g_norm = normalize_binary_path(g_path) if g_path else ""
        i_norm = normalize_binary_path(i_path) if i_path else ""
        if not g_norm or not i_norm or g_norm != i_norm:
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

    g_base = parse_ea(g_base_raw)
    i_base = parse_ea(i_base_raw)
    if g_base is None or i_base is None:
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

    def _unwrap(data: Any) -> List[Dict[str, Any]]:
        if isinstance(data, list):
            return [i for i in data if isinstance(i, dict)]
        if isinstance(data, dict):
            for key in ("result", "data"):
                val = data.get(key)
                if isinstance(val, list):
                    return [i for i in val if isinstance(i, dict)]
        return []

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
                summary_failed = int(failed_raw)
            except (TypeError, ValueError):
                summary_failed = None
        ok_raw = summary.get("ok")
        summary_ok = None
        if ok_raw is not None and not isinstance(ok_raw, bool):
            try:
                summary_ok = int(ok_raw)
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
                    failed = max(item_fail, exp - item_ok)
            else:
                applied = item_ok
            if is_truncated and (applied + failed) < exp:
                failed += exp - (applied + failed)
            if is_truncated and failed > item_fail:
                outcomes.append({
                    "addr": "?",
                    "ok": False,
                    "error": f"Mutation response truncated; {failed - item_fail} rename failure(s) or unverified item(s) omitted from preview",
                })
            return outcomes, applied, failed

        if summary_ok is not None or summary_failed is not None:
            failed = summary_failed or 0
            if summary_ok is not None:
                applied = summary_ok
            else:
                applied = 0 if is_truncated else max(0, exp - failed)
            if is_truncated and (applied + failed) < exp:
                failed += exp - (applied + failed)
            if is_truncated and failed > 0:
                outcomes.append({
                    "addr": "?",
                    "ok": False,
                    "error": f"Mutation response truncated; {failed} rename failure(s) or unverified item(s) omitted from preview",
                })
            return outcomes, applied, failed

        if is_truncated:
            if exp > 0:
                outcomes.append({
                    "addr": "?",
                    "ok": False,
                    "error": f"Mutation response truncated; {exp} rename outcome(s) unverified",
                })
            return outcomes, 0, exp
        return outcomes, exp, 0

    entries = _unwrap(payload)
    if entries:
        for entry in entries:
            outcomes.append(entry)
            if entry.get("error") or entry.get("ok") is False:
                failed += 1
            else:
                applied += 1
        if is_truncated and (applied + failed) < exp:
            unresolved = exp - (applied + failed)
            failed += unresolved
            outcomes.append({
                "addr": "?",
                "ok": False,
                "error": f"Mutation response truncated; {unresolved} {kind} outcome(s) unverified",
            })
        return outcomes, applied, failed

    if is_truncated:
        if exp > 0:
            outcomes.append({
                "addr": "?",
                "ok": False,
                "error": f"Mutation response truncated; {exp} {kind} outcome(s) unverified",
            })
        return outcomes, 0, exp

    return outcomes, exp, 0


def matched_pairs(
    ghidra_functions: List[Dict[str, Any]],
    ida_functions: List[Dict[str, Any]],
    ghidra_base: Any,
    ida_base: Any,
) -> List[Dict[str, Any]]:
    """Pair Ghidra and IDA function records aligned by identical RVA."""
    g_base = parse_ea(ghidra_base)
    i_base = parse_ea(ida_base)
    if g_base is None or i_base is None:
        raise ValueError("Both ghidra_base and ida_base must be valid addresses.")

    g_by_rva: Dict[int, Dict[str, Any]] = {}
    for item in ghidra_functions or []:
        if not isinstance(item, dict):
            continue
        ea = parse_ea(item.get("address"))
        if ea is None:
            continue
        g_by_rva[ea - g_base] = item

    i_by_rva: Dict[int, Dict[str, Any]] = {}
    for item in ida_functions or []:
        if not isinstance(item, dict):
            continue
        ea = parse_ea(item.get("addr") if item.get("addr") is not None else item.get("address"))
        if ea is None:
            continue
        i_by_rva[ea - i_base] = item

    pairs: List[Dict[str, Any]] = []
    for rva in sorted(set(g_by_rva) & set(i_by_rva)):
        pairs.append({
            "rva": rva,
            "ghidra_addr": hex(g_base + rva),
            "ida_addr": hex(i_base + rva),
            "ghidra": g_by_rva[rva],
            "ida": i_by_rva[rva],
        })
    return pairs


def extract_disasm_entry_comment(payload: Any) -> str:
    """Extract entry-point comment text from an ``ida-pro-mcp`` ``disasm`` response."""
    if not isinstance(payload, dict):
        return ""
    top_cmt = str(payload.get("comment") or "").strip()
    if top_cmt:
        return top_cmt
    asm_obj = payload.get("asm")
    if isinstance(asm_obj, dict) and asm_obj.get("lines") is not None:
        lines = asm_obj.get("lines")
    else:
        lines = payload.get("lines")
    if isinstance(lines, list) and lines:
        first = lines[0]
        if isinstance(first, dict):
            cmts = first.get("comments")
            if isinstance(cmts, list):
                joined = "\n".join(str(c).strip() for c in cmts if str(c or "").strip())
                if joined:
                    return joined
            single = str(first.get("comment") or "").strip()
            if single:
                return single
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
    if payload.get("comment") is not None:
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
    return True


def normalize_page_payload(payload: Any, *, item_key: str = "data") -> Dict[str, Any]:
    """Normalize single-query ida-pro-mcp page envelopes to a single page dict."""
    def _is_page_dict(obj: Any) -> bool:
        if not isinstance(obj, dict):
            return False
        if isinstance(obj.get(item_key), list) or isinstance(obj.get("data"), list):
            return True
        if any(obj.get(k) is not None for k in ("next_offset", "cursor", "total", "more", "truncated")):
            return True
        if obj.get("error") and "addr" not in obj and "name" not in obj:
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
    try:
        return int(cached_max) >= req_max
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
    g_base = parse_ea(ghidra_base)
    i_base = parse_ea(ida_base)
    if g_base is None or i_base is None:
        raise ValueError("Both ghidra_base and ida_base must be valid addresses.")

    pairs = matched_pairs(ghidra_functions, ida_functions, g_base, i_base)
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
