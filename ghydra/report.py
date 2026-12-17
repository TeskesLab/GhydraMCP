"""The report: Ghidra and Kuna on one binary, in one document.

The report answers three questions at once, about a binary nobody has opened
yet:

* what is in it - the program, its functions, its imports, its strings, as
  Ghidra sees them;
* what does the code look like - the recovered C and the disassembly, as
  Kuna recovers them;
* where should a human start in the debugger - the annotations for x64dbg.

The two tools see the same binary at the same addresses, so they are put side
by side: the functions Ghidra found, the functions Kuna found, and what is
missing from each.

The Ghidra side needs an instance that serves the API. When there is none,
a headless run is started for the report and stopped at the end of it - the
analysis is saved, so the project holds it and the program can be opened in
Ghidra later.

Three files come out:

* ``<name>-report.md`` - the report a human reads;
* ``<name>-report.json`` - the same, machine-readable;
* ``<name>-x64dbg.json`` - the annotations, for the debugger.
"""

from __future__ import annotations

import json
import os
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import ida as ida_helper
from . import kuna
from .client import GhidraHTTPClient
from .client.exceptions import GhidraError
from .headless import HeadlessError, HeadlessRunner, api_answers, binary_name, free_port
from .markdown import markdown_table
from .target import normalize_path


def is_local_host(host: str) -> bool:
    """Whether the host is this machine.

    A headless run is started here, so it serves this machine and no other:
    a remote target has to be up already. The name of the machine and the
    addresses of its own interfaces count as local - the server binds them
    all, so a run started here answers to them.

    The address is asked of the operating system: a socket that binds to an
    address of this machine is accepted, and one that binds to an address of
    somebody else is refused. A secondary address of a LAN card and an IPv6
    address that the name of the machine does not carry are both local, and
    neither is in the DNS of the hostname - which is why the list of the
    interfaces is not the answer.
    """
    name = str(host or "").strip().lower()
    if name in ("", "localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return True
    try:
        addresses = {str(info[4][0]) for info in socket.getaddrinfo(name, None)}
    except OSError:
        return False
    return any(address_is_local(address) for address in addresses)


def address_is_local(address: str) -> bool:
    """Whether the address belongs to this machine.

    The question is answered by the operating system: a socket that binds
    to an address of this machine is accepted, and one that binds to an
    address of somebody else is refused.
    """
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            probe = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue
        try:
            probe.bind((address, 0))
            return True
        except OSError:
            continue
        finally:
            probe.close()
    return False


def local_addresses() -> set:
    """The addresses of this machine."""
    out = {"127.0.0.1", "::1"}
    hostname = socket.gethostname()
    try:
        for info in socket.getaddrinfo(hostname, None):
            out.add(str(info[4][0]))
    except OSError:
        pass
    try:
        out.update(socket.gethostbyname_ex(hostname)[2])
    except OSError:
        pass
    return out


class ReportError(Exception):
    """A failure with a machine-readable code."""

    def __init__(self, message: str, code: str = "REPORT_ERROR") -> None:
        super().__init__(message)
        self.code = code


@dataclass
class ReportRequest:
    """What to report on, and how much of it."""

    binary: str
    output: Optional[str] = None
    port: int = 8192
    host: str = "127.0.0.1"
    ghidra_home: Optional[str] = None
    java_home: Optional[str] = None
    timeout: int = 900
    with_kuna: bool = True
    with_headless: bool = True
    keep: bool = False
    max_functions: int = 400
    max_strings: int = 300
    max_decompile: int = 12
    max_annotations: int = 60
    with_ida: bool = False
    ida_host: str = ""
    ida_port: int = 0
    ida_url: str = ""
    ida_config: Optional[Dict[str, Any]] = None


# ---------------------------------------------------------------- Ghidra


def _result(response: Dict[str, Any]) -> Any:
    return response.get("result") if isinstance(response, dict) else None


def _meta(response: Dict[str, Any]) -> Dict[str, Any]:
    meta = response.get("meta") if isinstance(response, dict) else None
    return meta if isinstance(meta, dict) else {}


def collect_ghidra(client: GhidraHTTPClient, request: ReportRequest) -> Dict[str, Any]:
    """What Ghidra knows about the program.

    Every call is optional: an endpoint that fails does not take the report
    down with it, because a report that is missing a section is worth more
    than no report at all.
    """
    out: Dict[str, Any] = {"errors": []}

    def safe(name: str, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Any:
        try:
            return client.get(endpoint, params)
        except GhidraError as exc:
            out["errors"].append(f"{name}: {exc}")
            return None

    program = safe("program", "program")
    out["program"] = _result(program) if program else {}

    if request.max_functions <= 1000:
        functions = safe("functions", "functions", {"limit": request.max_functions})
        out["functions"] = _result(functions) if functions else []
        out["function_total"] = _meta(functions).get("total", len(out["functions"]))
    else:
        fn_all: List[Dict[str, Any]] = []
        fn_total: Optional[int] = None
        offset = 0
        while len(fn_all) < request.max_functions:
            page_limit = min(request.max_functions - len(fn_all), 1000)
            page_env = safe("functions", "functions", {"limit": page_limit, "offset": offset})
            if not page_env:
                break
            batch = _result(page_env)
            if fn_total is None:
                raw_t = _meta(page_env).get("total")
                if isinstance(raw_t, int) and not isinstance(raw_t, bool):
                    fn_total = raw_t
            if not isinstance(batch, list) or not batch:
                break
            fn_all.extend(batch)
            if (fn_total is None and len(batch) < page_limit) or (fn_total is not None and offset + len(batch) >= fn_total):
                break
            offset += len(batch)
        out["functions"] = fn_all[:request.max_functions]
        out["function_total"] = fn_total if fn_total is not None else len(out["functions"])

    strings = safe("strings", "strings", {"limit": request.max_strings})
    out["strings"] = _result(strings) if strings else []
    out["string_total"] = _meta(strings).get("total", len(out["strings"]))

    imports = safe("imports", "symbols/imports", {"limit": request.max_functions})
    out["imports"] = _result(imports) if imports else []

    exports = safe("exports", "symbols/exports", {"limit": request.max_functions})
    out["exports"] = _result(exports) if exports else []

    segments = safe("segments", "segments")
    out["segments"] = _result(segments) if segments else []

    return out


# --------------------------------------------------------------- IDA Pro


def collect_ida(ghidra: Dict[str, Any], request: ReportRequest) -> Dict[str, Any]:
    """What IDA Pro knows about the program, verified by MD5/path identity."""
    program = ghidra.get("program") or {}
    md5 = str(program.get("executableMD5") or program.get("executableMd5") or program.get("md5") or "")
    try:
        client, _ = ida_helper.resolve_client(
            request.ida_config,
            host=request.ida_host or None,
            port=request.ida_port or None,
            url=request.ida_url or None,
            md5=md5,
            binary_path=request.binary,
        )
        health = client.health(require_idle=False)
        metadata = client.metadata()
        correlation = ida_helper.correlate_target(program, metadata, health)
        fn_list: List[Dict[str, Any]] = []
        seen_fn_keys = set()
        total: Any = None
        offset = 0
        fn_next: Any = None
        fn_trunc = False
        first_download_url = None
        first_error = None
        req_limit = max(0, int(request.max_functions))
        prev_next: Any = None
        for _page in range(500):
            if len(fn_list) >= req_limit:
                break
            page_count = min(req_limit - len(fn_list), 1000)
            try:
                fn_res = client.functions(offset=offset, count=page_count, fetch_full=True)
            except ida_helper.IDAError as exc:
                if _page == 0:
                    raise
                fn_trunc = True
                break
            if _page == 0 and fn_res.get("download_url"):
                first_download_url = fn_res.get("download_url")
            fn_page = ida_helper.core_ida_sync.normalize_page_payload(fn_res.get("data"), item_key="data")
            if fn_page.get("error"):
                err = str(fn_page["error"])
                code = ida_helper._classify_error_message(err)
                if _page == 0:
                    first_error = {"enabled": False, "errors": [f"ida ({code}): {err}"], "functions": []}
                    break
                fn_trunc = True
                break
            batch = fn_page.get("data") if isinstance(fn_page.get("data"), list) else []
            raw_total = fn_page.get("total")
            if total is None and isinstance(raw_total, int) and not isinstance(raw_total, bool):
                total = raw_total
            added_this_page = 0
            for fn in batch:
                if not isinstance(fn, dict):
                    continue
                raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
                addr_key = str(raw_addr).strip().lower() if raw_addr not in (None, "") else ""
                name_key = str(fn.get("name") or "").strip().lower()
                key = (addr_key, name_key) if (addr_key or name_key) else None
                if key is not None and key in seen_fn_keys:
                    continue
                if key is not None:
                    seen_fn_keys.add(key)
                fn_list.append(fn)
                added_this_page += 1
                if len(fn_list) >= req_limit:
                    break
            cursor_done = isinstance(fn_page.get("cursor"), dict) and fn_page["cursor"].get("done") is True
            nxt = None if cursor_done else ida_helper.core_ida_sync.next_disasm_offset(fn_page, offset)
            incomplete = ida_helper.core_ida_sync.cursor_incomplete(fn_page, offset)
            resp_trunc = bool(fn_res.get("truncated"))
            page_trunc = bool(fn_page.get("truncated")) and nxt is None and not cursor_done
            if _page > 0 and batch and added_this_page == 0:
                fn_trunc = True
                fn_next = nxt if nxt is not None else prev_next
                break
            if resp_trunc or page_trunc or (nxt is None and incomplete):
                fn_trunc = True
                fn_next = nxt if nxt is not None else (offset + len(batch) if batch else None)
                break
            if len(fn_list) >= req_limit:
                has_more = (nxt is not None) or (
                    isinstance(total, int) and not isinstance(total, bool) and total > len(fn_list)
                )
                fn_trunc = has_more
                fn_next = nxt if has_more else None
                break
            if nxt is not None:
                if not batch:
                    fn_trunc = True
                    fn_next = nxt
                    break
                prev_next = nxt
                offset = nxt
                continue
            if (
                not cursor_done
                and isinstance(total, int)
                and not isinstance(total, bool)
                and batch
                and (offset + len(batch)) < total
            ):
                prev_next = offset + len(batch)
                offset += len(batch)
                continue
            break
        else:
            fn_trunc = True
        if first_error is not None:
            return first_error
    except ida_helper.IDAError as exc:
        return {"enabled": False, "errors": [f"ida ({exc.code}): {exc}"], "functions": []}

    if total is None:
        total = len(fn_list)
    out_ida: Dict[str, Any] = {
        "enabled": True,
        "errors": [],
        "endpoint": client.endpoint,
        "health": health,
        "metadata": metadata,
        "correlation": correlation,
        "functions": fn_list,
        "function_total": total,
        "functions_truncated": fn_trunc,
        "_client": client,
    }
    if fn_next is not None:
        out_ida["functions_next_offset"] = fn_next
    if fn_trunc and first_download_url:
        out_ida["functions_download_url"] = first_download_url
    return out_ida


def collect_ida_code(ida_data: Dict[str, Any], chosen: List[Dict[str, Any]],
                     limit: int) -> List[Dict[str, Any]]:
    """Hex-Rays decompilation for chosen Ghidra functions, translated via RVA."""
    client = ida_data.get("_client")
    corr = ida_data.get("correlation") or {}
    if not ida_data.get("enabled") or client is None or not corr:
        return []
    g_base = corr.get("ghidra_image_base")
    i_base = corr.get("ida_image_base")
    g_space = corr.get("ghidra_base_space")
    i_space = corr.get("ida_base_space")
    if g_base in (None, "") or i_base in (None, ""):
        return []
    out: List[Dict[str, Any]] = []
    for item in chosen[:limit]:
        if not isinstance(item, dict) or item.get("isExternal") is True:
            continue
        raw_g = item.get("address")
        if isinstance(raw_g, bool) or raw_g in (None, ""):
            continue
        if isinstance(raw_g, int):
            if raw_g < 0:
                continue
            raw_g_text = hex(raw_g)
        else:
            raw_g_text = str(raw_g).strip()
        sp, ea = ida_helper.core_ida_sync.parse_ea_with_space(raw_g_text)
        if ea is None or ea < 0 or not ida_helper.core_ida_sync.is_image_address_space(sp, g_space):
            continue
        g_addr_arg = f"{sp}:{ea:x}" if (sp and sp.lower() != "ram") else hex(ea)
        try:
            ida_addr = ida_helper.ghidra_to_ida_address(
                g_addr_arg,
                g_base,
                i_base,
                ghidra_base_space=g_space,
                ida_base_space=i_space,
            )
        except ida_helper.IDAError:
            continue
        chunks: List[str] = []
        offset = 0
        truncated = False
        download_url: Optional[str] = None
        next_offset: Any = None
        total_lines: Any = None
        first_failed = False
        for _page in range(50):
            try:
                res = client.decompile(
                    ida_addr,
                    include_addresses=True,
                    max_lines=5000,
                    offset=offset,
                    fetch_full=True,
                )
            except ida_helper.IDAError:
                if not chunks:
                    first_failed = True
                else:
                    truncated = True
                    next_offset = offset
                break
            payload = res.get("data") if isinstance(res.get("data"), dict) else {}
            if "code" not in payload and isinstance(payload.get("result"), dict):
                payload = payload["result"]
            if total_lines is None and payload.get("total_lines") is not None:
                total_lines = payload.get("total_lines")
            chunk = str(payload.get("code") or "")
            cursor = payload.get("cursor")
            cursor_done = isinstance(cursor, dict) and cursor.get("done") is True
            cancelled = isinstance(cursor, dict) and cursor.get("cancelled") is True
            nxt = ida_helper.core_ida_sync.next_disasm_offset(payload, offset)
            incomplete = ida_helper.core_ida_sync.cursor_incomplete(payload, offset)
            if res.get("truncated"):
                if chunk:
                    chunks.append(chunk)
                truncated = True
                download_url = res.get("download_url")
                next_offset = nxt if nxt is not None else (offset if offset > 0 else None)
                break
            if chunk:
                chunks.append(chunk)
            if cancelled:
                truncated = True
                next_offset = nxt if nxt is not None else offset
                break
            if nxt is not None:
                next_offset = nxt
                offset = nxt
                continue
            if incomplete:
                truncated = True
                next_offset = offset
                break
            if payload.get("truncated") and not cursor_done:
                truncated = True
                next_offset = None
                break
            next_offset = None
            break
        else:
            truncated = True
            next_offset = offset

        if first_failed or not chunks:
            continue
        rec: Dict[str, Any] = {
            "address": format(ea, "x"),
            "ida_address": ida_addr,
            "name": item.get("name", ""),
            "code": "\n".join(chunks),
            "truncated": truncated,
        }
        if download_url:
            rec["download_url"] = download_url
        if next_offset is not None:
            rec["next_offset"] = next_offset
        if total_lines is not None:
            rec["total_lines"] = total_lines
        out.append(rec)
    return out


def compare_ghidra_ida(ghidra: Dict[str, Any], ida_data: Dict[str, Any]) -> Dict[str, Any]:
    """Compare Ghidra and IDA function sets aligned to Ghidra's image base."""
    corr = ida_data.get("correlation") or {}
    if not ida_data.get("enabled") or not corr:
        return {}
    g_base = corr.get("ghidra_image_base")
    i_base = corr.get("ida_image_base")
    g_space = corr.get("ghidra_base_space")
    i_space = corr.get("ida_base_space")
    if g_base in (None, "") or i_base in (None, ""):
        return {}

    def _addr_hex(raw: Any, base_space: Optional[str]) -> str:
        if isinstance(raw, bool) or raw in (None, ""):
            return ""
        if isinstance(raw, int):
            return format(raw, "x") if raw >= 0 else ""
        text = str(raw).strip()
        sp, ea = ida_helper.core_ida_sync.parse_ea_with_space(text)
        if ea is None or ea < 0 or not ida_helper.core_ida_sync.is_image_address_space(sp, base_space):
            return ""
        return format(ea, "x")

    ghidra_addresses: Dict[str, Dict[str, Any]] = {}
    for function in ghidra.get("functions") or []:
        if not isinstance(function, dict) or function.get("isExternal") is True:
            continue
        address = _addr_hex(function.get("address"), g_space)
        if address:
            ghidra_addresses[address] = function

    ida_addresses: Dict[str, Dict[str, Any]] = {}
    for function in ida_data.get("functions") or []:
        if not isinstance(function, dict) or function.get("isExternal") is True:
            continue
        raw_addr = function.get("addr") if function.get("addr") is not None else function.get("address")
        if isinstance(raw_addr, bool) or raw_addr in (None, ""):
            continue
        if isinstance(raw_addr, int):
            if raw_addr < 0:
                continue
            raw_addr_arg: Any = hex(raw_addr)
        else:
            raw_addr_arg = raw_addr
        try:
            translated = ida_helper.ida_to_ghidra_address(
                raw_addr_arg,
                i_base,
                g_base,
                ida_base_space=i_space,
                ghidra_base_space=g_space,
            )
        except ida_helper.IDAError:
            continue
        address = _addr_hex(translated, g_space)
        if address:
            ida_addresses[address] = function

    both = sorted(set(ghidra_addresses) & set(ida_addresses))
    only_ghidra = sorted(set(ghidra_addresses) - set(ida_addresses))
    only_ida = sorted(set(ida_addresses) - set(ghidra_addresses))

    def describe(addresses: List[str], source: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [
            {"address": address, "name": str((source.get(address) or {}).get("name", ""))}
            for address in addresses[:60]
        ]

    return {
        "both_count": len(both),
        "only_ghidra_count": len(only_ghidra),
        "only_ida_count": len(only_ida),
        "ghidra_reported": len(ghidra_addresses),
        "ida_reported": len(ida_addresses),
        "only_ghidra": describe(only_ghidra, ghidra_addresses),
        "only_ida": describe(only_ida, ida_addresses),
    }


def decompile_top(client: GhidraHTTPClient, addresses: List[str],
                  limit: int) -> List[Dict[str, Any]]:
    """The decompilation of the functions that matter most.

    The order comes from the caller, because the size of a function is
    something only the other tool knows.
    """
    out: List[Dict[str, Any]] = []
    for address in addresses[:limit]:
        # The address goes with its "0x": Ghidra reads a plain number as
        # decimal, and a wrong address decompiles the wrong function.
        try:
            response = client.get(f"functions/0x{address}/decompile")
        except GhidraError:
            continue
        result = _result(response)
        if not isinstance(result, dict):
            continue
        code = result.get("decompilation") or ""
        if not code:
            continue
        out.append({
            "address": address,
            "name": result.get("functionName", ""),
            "code": str(code),
        })
    return out


# ------------------------------------------------------------------ Kuna


def collect_kuna(binary: str, request: ReportRequest) -> Dict[str, Any]:
    """What Kuna recovered: the export, its index and the C of the functions.

    The export is reused when it is already there: Kuna loads and analyses
    the whole image on every invocation, so a second export of the same
    binary is the most expensive no-op there is.
    """
    out: Dict[str, Any] = {"enabled": False, "errors": []}
    try:
        report = kuna.export(binary, config=kuna.config_section())
    except kuna.KunaError as exc:
        out["errors"].append(f"kuna: {exc}")
        return out

    directory = report.get("dir", "")
    out["enabled"] = True
    out["directory"] = directory
    out["functions"] = report.get("functions", 0)
    out["failed"] = report.get("failed", 0)
    out["reused"] = report.get("reused", False)

    records = kuna.index_records(directory) if directory else []
    out["index"] = records
    return out


def collect_kuna_code(kuna_data: Dict[str, Any], chosen: List[Dict[str, Any]],
                       limit: int) -> List[Dict[str, Any]]:
    """The C that Kuna recovered, for the functions that were chosen.

    The report puts the two decompilers side by side, so it needs what each
    of them says - not only what Ghidra says. The C is read out of the
    export on disk, the same way the index was.
    """
    directory = kuna_data.get("directory", "")
    if not directory or not kuna_data.get("enabled"):
        return []
    records = kuna_functions_by_address(kuna_data.get("index") or [])
    out: List[Dict[str, Any]] = []
    for item in chosen[:limit]:
        address = _hex(item.get("address"))
        record = records.get(address)
        if not record:
            continue
        try:
            code = kuna.extract_c(directory, record, 8192)
        except Exception:
            code = None
        if not code:
            continue
        out.append({
            "address": address,
            "name": record.get("name", ""),
            "code": str(code),
        })
    return out


def compare_tools(ghidra: Dict[str, Any], kuna_data: Dict[str, Any]) -> Dict[str, Any]:
    """What one of the two tools saw and the other did not.

    Both tools work on the same file and report the same addresses, so their
    functions can be put side by side. A function only one of them found is
    a fact about the two tools rather than about the binary - and it is the
    fastest way to see where the two decompilers disagree.
    """
    def _addr_hex(raw: Any) -> str:
        text = str(raw or "").strip()
        if not text:
            return ""
        if ":" in text:
            space, rest = text.split(":", 1)
            if space.strip().lower() != "ram":
                return ""
            text = rest.strip()
        return _hex(text)

    ghidra_addresses: Dict[str, Dict[str, Any]] = {}
    for function in ghidra.get("functions") or []:
        address = _addr_hex(function.get("address"))
        if address:
            ghidra_addresses[address] = function
    kuna_addresses = kuna_functions_by_address(kuna_data.get("index") or [])

    both = sorted(set(ghidra_addresses) & set(kuna_addresses))
    only_ghidra = sorted(set(ghidra_addresses) - set(kuna_addresses))
    only_kuna = sorted(set(kuna_addresses) - set(ghidra_addresses))

    def describe(addresses: List[str], source: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [
            {"address": address, "name": str((source.get(address) or {}).get("name", ""))}
            for address in addresses[:60]
        ]

    return {
        "both_count": len(both),
        "only_ghidra_count": len(only_ghidra),
        "only_kuna_count": len(only_kuna),
        "ghidra_reported": len(ghidra_addresses),
        "kuna_reported": len(kuna_addresses),
        "only_ghidra": describe(only_ghidra, ghidra_addresses),
        "only_kuna": describe(only_kuna, kuna_addresses),
    }


def kuna_functions_by_address(records: List[dict]) -> Dict[str, dict]:
    """The Kuna index, keyed by the address it gives.

    The address is the one in the file, the same one Ghidra gives, so the two
    tools are put side by side without any conversion.
    """
    out: Dict[str, dict] = {}
    for record in records:
        address = str(record.get("addr") or "").lower()
        if address.startswith("0x"):
            address = address[2:]
        if address:
            out[address] = record
    return out


# ------------------------------------------------------------- the report


def _hex(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    try:
        return format(int(text, 16), "x")
    except (TypeError, ValueError):
        return text


def interesting_functions(ghidra: Dict[str, Any], kuna_data: Dict[str, Any],
                          limit: int) -> List[Dict[str, Any]]:
    """The functions worth a human's attention.

    Two groups: the ones Kuna found big, and the ones Ghidra found with a
    name of their own. A function that both tools found is more interesting
    than one that only one of them found.

    A stripped binary read without Kuna leaves both groups empty - every
    name is one Ghidra made up, and nothing was measured. A report with
    nothing in it is worse than one with the code in it, so there is a third
    group for that case: the functions that are really in the program, the
    ones that take arguments first.
    """
    by_address = kuna_functions_by_address(kuna_data.get("index") or [])
    functions = ghidra.get("functions") or []

    def address_of(function: Dict[str, Any]) -> str:
        return _hex(function.get("address"))

    scored: List[Dict[str, Any]] = []
    for function in functions:
        address = address_of(function)
        record = by_address.get(address)
        size = int(record.get("size") or 0) if record else 0
        name = str(function.get("name") or "")
        named = not name.startswith("FUN_") and not name.startswith("LAB_")
        scored.append({
            "address": address,
            "name": name,
            "signature": function.get("signature", ""),
            "comment": function.get("comment") or "",
            "kuna_name": record.get("name") if record else None,
            "kuna_size": size,
            "named": named,
            "external": bool(function.get("isExternal")),
            "thunk": bool(function.get("isThunk")),
            "parameters": int(function.get("parameterCount") or 0),
        })

    scored.sort(key=lambda item: (item["kuna_size"], item["named"]), reverse=True)

    chosen: List[Dict[str, Any]] = []
    seen = set()

    def take(item: Dict[str, Any]) -> None:
        if item["address"] in seen:
            return
        seen.add(item["address"])
        chosen.append(item)

    for item in scored:
        if item["kuna_size"] > 0:
            take(item)
        if len(chosen) >= limit:
            break
    for item in scored:
        if item["named"] and not item["external"]:
            take(item)
        if len(chosen) >= limit:
            break

    if not chosen:
        # Nothing ranked anything. The fallback is the code itself: the real
        # functions - not the thunks, not the ones outside the program - with
        # the ones that take arguments first, and the rest in the order they
        # come in the program.
        fallback = [item for item in scored
                    if not item["external"] and not item["thunk"]]
        fallback.sort(key=lambda item: (-item["parameters"], item["address"]))
        for item in fallback:
            take(item)
            if len(chosen) >= limit:
                break

    return chosen[:limit]


def build_annotations(binary: str, program: Dict[str, Any],
                      chosen: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The annotations for x64dbg.

    The addresses are the ones in the file. The debugger works on the live
    process, where the module was loaded wherever the loader put it, so the
    conversion is left to the moment the annotations are applied - it needs
    the module base, and only the debugger knows it.
    """
    image_base = program.get("imageBase", "")
    annotations = []
    for item in chosen:
        comments = []
        if item.get("signature"):
            comments.append(str(item["signature"]))
        if item.get("kuna_size"):
            comments.append(f"{item['kuna_size']} bytes")
        if item.get("kuna_name") and item["kuna_name"] != item["name"]:
            comments.append(f"kuna: {item['kuna_name']}")
        if item.get("comment"):
            comments.append(str(item["comment"]))
        annotations.append({
            "address": item["address"],
            "name": item["name"],
            "comment": " - ".join(comments),
        })
    return {
        "binary": binary,
        "image_base": image_base,
        "note": ("The addresses are the ones in the file. The runtime address "
                 "is static - image_base + module_base."),
        "annotations": annotations,
    }


def progress_note(progress: Any, message: str) -> None:
    """Say something about a phase, when there is somebody to say it to."""
    if progress is not None and hasattr(progress, "note"):
        progress.note(message)


def _instance_binary(client: GhidraHTTPClient) -> str:
    """The binary the instance has open, as the instance reports it.

    An empty answer means the instance did not say, and the caller treats
    that as "no reason to refuse it".
    """
    try:
        response = client.get("/program")
    except GhidraError:
        return ""
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return ""
    return str(result.get("path") or result.get("name") or "")


def _normalized_path(path: str) -> str:
    """The path, the way the two sides write it.

    Java writes the path of the executable with a slash in front of the
    drive - "/C:/dir/file" - and the shell writes it without.
    """
    text = str(path or "").strip()
    if not text:
        return ""
    if len(text) > 2 and text[0] == "/" and text[2] == ":":
        text = text[1:]
    return normalize_path(text)


def _serves_binary(client: GhidraHTTPClient, binary: str) -> bool:
    """Whether the instance has the binary that was asked for.

    The report labels its files with the binary that was asked for and
    carries the addresses of the program the instance has - so an instance
    with another file open would produce a report that says one thing and
    shows another.

    The full path is what tells two files with the same name apart: a
    CodeBrowser that serves /a/foo.exe is not serving the /b/foo.exe that
    the report asks about, and a report that combined the Ghidra addresses
    of the first with the Kuna output of the second would be about a file
    nobody has. The name is only the answer when one of the two paths is
    not known.
    """
    actual = _instance_binary(client)
    if not actual:
        return True
    wanted_path = _normalized_path(binary)
    actual_path = _normalized_path(actual)
    if wanted_path and actual_path:
        return wanted_path == actual_path
    wanted = binary_name(binary).lower()
    if not wanted:
        return True
    return binary_name(actual).lower() == wanted


def build_report(request: ReportRequest, progress: Any = None) -> Dict[str, Any]:
    """Collect everything and put it together.

    The phases are said out loud when a progress reporter is given: an
    analysis of a big binary takes minutes, and a decompiler that loads
    the whole image on every run takes more.
    """

    def step(message: str):
        """A phase, said out loud - or nothing at all."""
        if progress is None:
            import contextlib
            return contextlib.nullcontext()
        return progress.step(message)

    binary = os.path.abspath(os.path.expanduser(request.binary))
    if not os.path.isfile(binary):
        raise ReportError(f"no such binary: {request.binary}", code="REPORT_NO_FILE")

    runner: Optional[HeadlessRunner] = None
    started = False
    port = request.port

    if api_answers(request.host, port):
        # An instance is already serving. It has to be serving THIS binary.
        client = GhidraHTTPClient(host=request.host, port=port, timeout=request.timeout)
        if not _serves_binary(client, binary):
            if not request.with_headless:
                raise ReportError(
                    f"the instance on {request.host}:{port} has another binary "
                    f"open, not {os.path.basename(binary)}",
                    code="REPORT_WRONG_BINARY",
                )
            # Another run is started, on the next free port, for the binary
            # that was asked for.
            if not is_local_host(request.host):
                raise ReportError(
                    f"the instance on {request.host}:{port} has another binary "
                    f"open, not {os.path.basename(binary)}, and a headless run "
                    "only serves this machine. Start the run there, or point the "
                    "report at this machine.",
                    code="REPORT_WRONG_BINARY",
                )
            port = free_port(request.host, port)
            with step("starting a headless run for this binary"):
                runner = HeadlessRunner(
                    binary=binary,
                    port=port,
                    ghidra_home=request.ghidra_home,
                    java_home=request.java_home,
                    host=request.host,
                )
                try:
                    runner.start(timeout=request.timeout)
                except HeadlessError as exc:
                    # The run that was started is not left behind: it would
                    # keep the port and the project busy.
                    runner.stop()
                    raise ReportError(str(exc), code=exc.code) from None
            started = True
    else:
        if not request.with_headless:
            raise ReportError(
                f"no Ghidra instance is serving on {request.host}:{request.port}",
                code="REPORT_NO_INSTANCE",
            )
        if not is_local_host(request.host):
            # A headless run is started here, on this machine, and it serves
            # this machine. A remote target has to be up already - starting
            # a run for it would wait for an answer that cannot come.
            raise ReportError(
                f"no Ghidra instance is serving on {request.host}:{request.port}, "
                "and a headless run only serves this machine. Start the instance "
                "there, or point the report at this machine.",
                code="REPORT_NO_INSTANCE",
            )
        try:
            with step("starting a headless run (the analysis takes a while)"):
                runner = HeadlessRunner(
                    binary=binary,
                    port=port,
                    ghidra_home=request.ghidra_home,
                    java_home=request.java_home,
                    host=request.host,
                )
                runner.start(timeout=request.timeout)
        except HeadlessError as exc:
            if runner is not None:
                runner.stop()
            raise ReportError(str(exc), code=exc.code) from None
        started = True

    try:
        client = GhidraHTTPClient(host=request.host, port=port, timeout=request.timeout)
        with step("reading the program from Ghidra"):
            ghidra = collect_ghidra(client, request)

        kuna_data: Dict[str, Any] = {"enabled": False, "errors": [], "index": []}
        if request.with_kuna:
            with step("running Kuna (it loads and analyses the whole image)"):
                kuna_data = collect_kuna(binary, request)
            if kuna_data.get("enabled"):
                if kuna_data.get("reused"):
                    progress_note(progress, "the export was reused - no analysis was needed")
                else:
                    progress_note(progress,
                                  f"{kuna_data.get('functions', 0)} functions recovered")

        with step("decompiling the functions that matter"):
            chosen = interesting_functions(ghidra, kuna_data, request.max_annotations)
            addresses = [item["address"] for item in chosen]
            decompiled = decompile_top(client, addresses, request.max_decompile)
            kuna_code = collect_kuna_code(kuna_data, chosen, request.max_decompile)

        report = {
            "generated_at": time.time(),
            "binary": binary,
            "ghidra": ghidra,
            "kuna": {key: value for key, value in kuna_data.items() if key != "index"},
            "comparison": compare_tools(ghidra, kuna_data),
            "functions": chosen,
            "decompiled": decompiled,
            "kuna_code": kuna_code,
            "annotations": build_annotations(binary, ghidra.get("program") or {}, chosen),
        }
        if request.with_ida:
            with step("reading second opinion from IDA Pro"):
                ida_data = collect_ida(ghidra, request)
            ida_code = collect_ida_code(ida_data, chosen, request.max_decompile)
            report["ida"] = {
                key: value for key, value in ida_data.items()
                if key not in ("_client", "functions")
            }
            report["ida_code"] = ida_code
            report["ida_comparison"] = compare_ghidra_ida(ghidra, ida_data)
        return report
    finally:
        if started and runner is not None and not request.keep:
            runner.stop()


# ------------------------------------------------------------- rendering


def _permissions(segment: Dict[str, Any]) -> str:
    """The access of a segment, the way it is written."""
    flags = ""
    if segment.get("isRead"):
        flags += "r"
    if segment.get("isWrite"):
        flags += "w"
    if segment.get("isExecute"):
        flags += "x"
    return flags or "-"


def render_markdown(report: Dict[str, Any]) -> str:
    """The report a human reads."""
    ghidra = report.get("ghidra", {})
    program = ghidra.get("program", {}) or {}
    kuna_data = report.get("kuna", {}) or {}
    chosen = report.get("functions", []) or []

    out: List[str] = []
    out.append(f"# {os.path.basename(report.get('binary', ''))} - analysis report\n")
    out.append(f"- Binary: `{report.get('binary', '')}`")
    out.append(f"- Generated: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(report.get('generated_at', 0)))}")
    if program.get("language"):
        out.append(f"- Language: {program.get('language')} ({program.get('compiler', '')})")
    if program.get("imageBase"):
        out.append(f"- Image base: `{program.get('imageBase')}`")
    if program.get("path"):
        out.append(f"- Path in the program: `{program.get('path')}`")
    out.append("")

    statistics = program.get("statistics", {}) or {}
    out.append("## What Ghidra found\n")
    out.append(markdown_table(
        ["What", "How many"],
        [
            ["Functions", statistics.get("functionCount", ghidra.get("function_total", 0))],
            ["Symbols", statistics.get("symbolCount", "-")],
            ["Memory blocks", statistics.get("memoryBlockCount", "-")],
            ["Strings", ghidra.get("string_total", 0)],
            ["Imports", len(ghidra.get("imports") or [])],
            ["Exports", len(ghidra.get("exports") or [])],
        ],
    ))

    if ghidra.get("errors"):
        out.append("### What could not be read\n")
        for error in ghidra["errors"]:
            out.append(f"- {error}")
        out.append("")

    segments = ghidra.get("segments") or []
    if segments:
        out.append("## Segments\n")
        rows = []
        for segment in segments:
            rows.append([
                segment.get("name", ""),
                segment.get("start", segment.get("address", "")),
                segment.get("size", ""),
                _permissions(segment),
            ])
        out.append(markdown_table(["Name", "Start", "Size", "Access"], rows))

    imports = ghidra.get("imports") or []
    if imports:
        out.append("## Imports\n")
        rows = []
        for entry in imports[:60]:
            if isinstance(entry, dict):
                rows.append([entry.get("name", ""), entry.get("address", ""),
                             entry.get("library", entry.get("namespace", ""))])
            else:
                rows.append([str(entry), "", ""])
        out.append(markdown_table(["Name", "Address", "Library"], rows))
        if len(imports) > 60:
            out.append(f"\n_and {len(imports) - 60} more_\n")

    out.append("## What Kuna found\n")
    if kuna_data.get("enabled"):
        out.append(markdown_table(
            ["What", "How many"],
            [
                ["Functions recovered", kuna_data.get("functions", 0)],
                ["Failed", kuna_data.get("failed", 0)],
                ["Export reused", "yes" if kuna_data.get("reused") else "no"],
                ["Directory", kuna_data.get("directory", "")],
            ],
        ))
    else:
        out.append("_Kuna was not run._\n")
        for error in (kuna_data.get("errors") or []):
            out.append(f"- {error}")
        out.append("")

    comparison = report.get("comparison") or {}
    if comparison:
        out.append("## What one tool saw and the other did not\n")
        out.append(markdown_table(
            ["", "Ghidra", "Kuna"],
            [
                ["Functions reported", comparison.get("ghidra_reported", 0),
                 comparison.get("kuna_reported", 0)],
                ["Seen by both", comparison.get("both_count", 0), ""],
                ["Seen by this one only", comparison.get("only_ghidra_count", 0),
                 comparison.get("only_kuna_count", 0)],
            ],
        ))
        out.append("The two tools work on the same file, so their functions "
                   "line up by address. A function only one of them found is "
                   "a difference between the tools, not a fact about the "
                   "binary - and it is where the two decompilers disagree.\n")
        only_kuna = comparison.get("only_kuna") or []
        if only_kuna:
            out.append("### Only Kuna found them\n")
            out.append(markdown_table(["Address", "Name"],
                              [[item.get("address", ""), item.get("name", "")]
                               for item in only_kuna]))
        only_ghidra = comparison.get("only_ghidra") or []
        if only_ghidra:
            out.append("### Only Ghidra found them\n")
            out.append(markdown_table(["Address", "Name"],
                              [[item.get("address", ""), item.get("name", "")]
                               for item in only_ghidra]))
        out.append("")

    out.append("## The functions worth a look\n")
    rows = []
    for item in chosen[:60]:
        rows.append([
            item.get("address", ""),
            item.get("name", ""),
            item.get("kuna_size", ""),
            (item.get("signature") or "")[:70],
        ])
    out.append(markdown_table(["Address", "Name", "Bytes", "Signature"], rows))

    strings = ghidra.get("strings") or []
    if strings:
        out.append("## Strings\n")
        rows = []
        for entry in strings[:40]:
            if isinstance(entry, dict):
                rows.append([entry.get("address", ""), (entry.get("value", "") or "")[:80]])
            else:
                rows.append(["", str(entry)[:80]])
        out.append(markdown_table(["Address", "Value"], rows))
        if len(strings) > 40:
            out.append(f"\n_and {len(strings) - 40} more in the JSON report_\n")

    decompiled = report.get("decompiled") or []
    if decompiled:
        out.append("## Decompilation\n")
        by_address = {item["address"]: item for item in chosen}
        for item in decompiled:
            name = by_address.get(item["address"], {}).get("name", item["address"])
            out.append(f"### {name} (`{item['address']}`)\n")
            out.append("```c")
            out.append(item["code"].rstrip())
            out.append("```\n")

    kuna_code = report.get("kuna_code") or []
    if kuna_code:
        out.append("## What Kuna recovered\n")
        for item in kuna_code:
            out.append(f"### {item.get('name') or item.get('address')} "
                       f"(`{item.get('address')}`)\n")
            out.append("```c")
            out.append(str(item.get("code", "")).rstrip())
            out.append("```\n")

    ida_data = report.get("ida")
    if isinstance(ida_data, dict):
        out.append("## What IDA Pro found\n")
        if ida_data.get("enabled"):
            corr = ida_data.get("correlation") or {}
            health = ida_data.get("health") or {}
            out.append(markdown_table(
                ["What", "Value"],
                [
                    ["Endpoint", ida_data.get("endpoint", "")],
                    ["Functions reported", ida_data.get("function_total", 0)],
                    ["Hex-Rays ready", "yes" if health.get("hexrays_ready") else "no"],
                    ["IDA image base", corr.get("ida_image_base", "")],
                    ["Image base delta", corr.get("delta", "0x0")],
                ],
            ))
            if ida_data.get("functions_truncated"):
                extra = []
                if ida_data.get("functions_next_offset") is not None:
                    extra.append(f"next_offset={ida_data['functions_next_offset']}")
                if ida_data.get("functions_download_url"):
                    extra.append(f"download={ida_data['functions_download_url']}")
                suffix = f" ({', '.join(extra)})" if extra else ""
                out.append(f"_IDA function listing was truncated{suffix}; comparison covers only the fetched subset._\n")
        else:
            out.append("_IDA Pro was not attached._\n")
            for error in (ida_data.get("errors") or []):
                out.append(f"- {error}")
            out.append("")

        ida_comp = report.get("ida_comparison") or {}
        if ida_comp:
            out.append("## Ghidra vs IDA Pro\n")
            out.append(markdown_table(
                ["", "Ghidra", "IDA Pro"],
                [
                    ["Functions reported", ida_comp.get("ghidra_reported", 0),
                     ida_comp.get("ida_reported", 0)],
                    ["Seen by both", ida_comp.get("both_count", 0), ""],
                    ["Seen by this one only", ida_comp.get("only_ghidra_count", 0),
                     ida_comp.get("only_ida_count", 0)],
                ],
            ))

        ida_code = report.get("ida_code") or []
        if ida_code:
            out.append("## What Hex-Rays recovered\n")
            for item in ida_code:
                out.append(
                    f"### {item.get('name') or item.get('address')} "
                    f"(`{item.get('address')}` / IDA `{item.get('ida_address')}`)\n"
                )
                if item.get("truncated"):
                    details = []
                    if item.get("next_offset") is not None:
                        details.append(f"next_offset={item['next_offset']}")
                    if item.get("download_url"):
                        details.append(f"download={item['download_url']}")
                    detail_suffix = f" ({', '.join(details)})" if details else ""
                    out.append(f"> **Warning:** Hex-Rays decompilation is truncated (partial output){detail_suffix}.\n")
                out.append("```c")
                out.append(str(item.get("code", "")).rstrip())
                out.append("```\n")

    annotations = (report.get("annotations") or {}).get("annotations") or []
    if annotations:
        out.append("## For the debugger\n")
        out.append(f"{len(annotations)} annotations are ready for x64dbg, in the "
                   f"`<name>-x64dbg.json` file next to this one. The addresses "
                   f"are the ones in the file; the debugger adds the module base.\n")

    return "\n".join(out)


def write_report(report: Dict[str, Any], output: Optional[str] = None) -> Dict[str, str]:
    """Write the three files and say where they are."""
    binary = report.get("binary", "")
    stem = os.path.splitext(os.path.basename(binary))[0] or "binary"
    directory = os.path.abspath(os.path.expanduser(output)) if output else os.getcwd()
    os.makedirs(directory, exist_ok=True)

    paths = {
        "markdown": os.path.join(directory, f"{stem}-report.md"),
        "json": os.path.join(directory, f"{stem}-report.json"),
        "annotations": os.path.join(directory, f"{stem}-x64dbg.json"),
    }

    with open(paths["markdown"], "w", encoding="utf-8") as handle:
        handle.write(render_markdown(report))
    with open(paths["json"], "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
    with open(paths["annotations"], "w", encoding="utf-8") as handle:
        json.dump(report.get("annotations", {}), handle, indent=2, ensure_ascii=False)

    return paths
