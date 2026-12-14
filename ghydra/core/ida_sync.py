"""Pure-Python diff and sync planning between Ghidra and IDA Pro.

Contains zero I/O or global state so ``scripts/gen_core.py`` can splice it into
``bridge_mcp_hydra.py`` without duplication.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

SYNC_DIRECTIONS = ("ghidra-to-ida", "ida-to-ghidra")

_GENERIC_NAME_RE = re.compile(
    r"^(?:FUN_|sub_|LAB_|loc_|j_sub_|nullsub_)[0-9a-fA-F]+$",
    re.IGNORECASE,
)


def is_generic_name(name: Any) -> bool:
    """Return True if *name* is empty or an auto-generated placeholder name."""
    text = str(name or "").strip()
    if not text:
        return True
    return bool(_GENERIC_NAME_RE.match(text))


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

    shared_rvas = sorted(set(g_by_rva) & set(i_by_rva))
    renames: List[Dict[str, Any]] = []
    comments: List[Dict[str, Any]] = []
    signatures: List[Dict[str, Any]] = []
    conflicts: List[Dict[str, Any]] = []

    for rva in shared_rvas:
        g_fn = g_by_rva[rva]
        i_fn = i_by_rva[rva]
        ghidra_addr = hex(g_base + rva)
        ida_addr = hex(i_base + rva)

        g_name = str(g_fn.get("name") or "").strip()
        i_name = str(i_fn.get("name") or "").strip()
        g_cmt = str(g_fn.get("comment") or g_fn.get("plateComment") or "").strip()
        i_cmt = str(i_fn.get("comment") or "").strip()
        g_sig = str(g_fn.get("signature") or "").strip()
        i_sig = str(i_fn.get("signature") or i_fn.get("prototype") or i_fn.get("type") or "").strip()

        if direction == "ghidra-to-ida":
            src_name, dst_name = g_name, i_name
            src_cmt, dst_cmt = g_cmt, i_cmt
            src_sig, dst_sig = g_sig, i_sig
            src_addr, dst_addr = ghidra_addr, ida_addr
        else:
            src_name, dst_name = i_name, g_name
            src_cmt, dst_cmt = i_cmt, g_cmt
            src_sig, dst_sig = i_sig, g_sig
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
            if overwrite_named or not dst_cmt:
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
            if overwrite_named or not dst_sig:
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
        "matched_functions": len(shared_rvas),
        "renames": renames,
        "comments": comments,
        "signatures": signatures,
        "conflicts": conflicts,
        "summary": {
            "matched_functions": len(shared_rvas),
            "renames": len(renames),
            "comments": len(comments),
            "signatures": len(signatures),
            "conflicts": len(conflicts),
        },
    }
