"""Pure Frida trace specification, JS generation, capture diff, and static correlation (I1).

This module has no I/O, no Frida runtime imports, and no ``ghydra.*`` imports so
``scripts/gen_core.py`` can generate an exact copy into ``bridge_mcp_hydra.py``.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional

MAX_CAPTURE_EVENTS = 5000
MAX_HOOKS = 64
MAX_DURATION_SEC = 120.0
MAX_ARG_PREVIEW = 256
MAX_DUMP_BYTES = 64 * 1024 * 1024
MAX_OBSERVED_STRINGS = 50
MAX_COMPARISON_DIFFS = 50

VALID_ARG_TYPES = ("ptr", "int", "uint", "utf8", "utf16", "ansi", "bytes")
_CAPTURE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX_EA_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")
_NON_IMAGE_SPACES = frozenset({"external", "stack", "register", "const", "unique", "hash", "variable"})


def validate_capture_id(capture_id: str) -> str:
    """Validate and return a safe capture identifier usable as a filename stem."""
    text = str(capture_id or "").strip()
    if (
        not text
        or text.startswith(".")
        or ".." in text
        or "/" in text
        or "\\" in text
        or not _CAPTURE_ID_RE.match(text)
    ):
        raise ValueError(
            f"Invalid Frida capture ID {capture_id!r}; expected 1-64 characters of [A-Za-z0-9._-] without leading dot or '..'."
        )
    return text


def capture_digest(target: str, scenario: str = "") -> str:
    """Stable 12-hex capture identifier prefix derived from target and scenario."""
    key = f"{str(target or '').strip()}|{str(scenario or '').strip()}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def parse_frida_ea(value: Any) -> Optional[int]:
    """Parse an integer, ``0x`` hex, or ``space:hex`` address into a non-negative int."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    text = str(value).strip()
    if not text or "::" in text or "_" in text:
        return None
    if ":" in text:
        space, rest = text.split(":", 1)
        sp = space.strip()
        if not sp or sp.lower() in _NON_IMAGE_SPACES:
            return None
        text = rest.strip()
    if not text or not _HEX_EA_RE.match(text):
        return None
    try:
        parsed = int(text, 16)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None


def normalize_hook_specs(
    specs: Any,
    *,
    static_image_base: Any = None,
    runtime_module_base: Any = None,
    module_name: str = "",
) -> List[Dict[str, Any]]:
    """Validate and normalize hook specifications into a uniform list of dicts."""
    if specs is None:
        raise ValueError("At least one Frida hook target is required.")
    raw_items: Any = specs
    if isinstance(specs, str):
        text = specs.strip()
        if not text:
            raise ValueError("At least one Frida hook target is required.")
        if text.startswith("[") or text.startswith("{"):
            try:
                raw_items = json.loads(text)
            except ValueError as exc:
                raise ValueError(f"Invalid hooks JSON: {exc}") from exc
        else:
            raw_items = [{"target": part.strip()} for part in text.split(",") if part.strip()]
    if isinstance(raw_items, dict):
        raw_items = [raw_items]
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError("hooks must be a non-empty list, dict, or JSON string.")
    if len(raw_items) > MAX_HOOKS:
        raise ValueError(f"Too many Frida hooks ({len(raw_items)}); maximum is {MAX_HOOKS}.")

    s_base = parse_frida_ea(static_image_base)
    r_base = parse_frida_ea(runtime_module_base)
    if static_image_base not in (None, "") and s_base is None:
        raise ValueError(f"Invalid static_image_base {static_image_base!r}.")
    if runtime_module_base not in (None, "") and r_base is None:
        raise ValueError(f"Invalid runtime_module_base {runtime_module_base!r}.")

    normalized: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_items):
        if isinstance(item, str):
            entry: Dict[str, Any] = {"target": item.strip()}
        elif isinstance(item, dict):
            entry = dict(item)
        else:
            raise ValueError(f"Hook #{idx} must be a string or object.")

        raw_target = entry.get("target")
        if raw_target is None or isinstance(raw_target, bool):
            raise ValueError(f"Hook #{idx} is missing a valid 'target'.")
        target = str(raw_target).strip()
        if not target:
            raise ValueError(f"Hook #{idx} 'target' must not be empty.")

        raw_arg_types = entry.get("arg_types")
        arg_types: List[str] = []
        if raw_arg_types is not None:
            if not isinstance(raw_arg_types, list):
                raise ValueError(f"Hook {target!r} 'arg_types' must be a list.")
            for at in raw_arg_types:
                at_norm = str(at or "").strip().lower()
                if at_norm not in VALID_ARG_TYPES:
                    raise ValueError(f"Hook {target!r} unsupported arg type {at!r}; expected {VALID_ARG_TYPES}.")
                arg_types.append(at_norm)

        raw_count = entry.get("arg_count")
        if raw_count is not None:
            if isinstance(raw_count, bool):
                raise ValueError(f"Hook {target!r} 'arg_count' must be an integer.")
            try:
                arg_count = int(raw_count)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Hook {target!r} invalid arg_count {raw_count!r}.") from exc
            if not (0 <= arg_count <= 8):
                raise ValueError(f"Hook {target!r} arg_count {arg_count} out of range (0-8).")
        else:
            arg_count = len(arg_types) if arg_types else 2
        if not arg_types:
            arg_types = ["ptr"] * arg_count
        elif len(arg_types) < arg_count:
            arg_types = arg_types + ["ptr"] * (arg_count - len(arg_types))
        else:
            arg_types = arg_types[:arg_count]

        kind = ""
        symbol = ""
        mod = str(entry.get("module") or module_name or "").strip()
        rva: Optional[int] = None
        static_addr: Optional[int] = None
        runtime_addr: Optional[int] = None

        lowered = target.lower()
        mode_hint = str(entry.get("mode") or "").strip().lower()
        if lowered.startswith("export:"):
            kind = "export"
            symbol = target.split(":", 1)[1].strip()
        elif lowered.startswith("symbol:"):
            kind = "symbol"
            symbol = target.split(":", 1)[1].strip()
        elif lowered.startswith("rva:"):
            kind = "rva"
            parsed = parse_frida_ea(target.split(":", 1)[1].strip())
            if parsed is None:
                raise ValueError(f"Invalid RVA target {target!r}.")
            rva = parsed
        elif "!" in target:
            kind = "module_export"
            mod_part, sym_part = target.split("!", 1)
            mod = mod_part.strip() or mod
            symbol = sym_part.strip()
        elif lowered.startswith("0x") or (":" in target and "::" not in target):
            parsed = parse_frida_ea(target)
            if parsed is None:
                raise ValueError(f"Invalid address target {target!r}.")
            kind = "address"
            if mode_hint == "rva":
                kind = "rva"
                rva = parsed
            elif mode_hint == "static" or (s_base is not None and mode_hint != "runtime" and parsed >= s_base):
                static_addr = parsed
                if s_base is not None and parsed >= s_base:
                    rva = parsed - s_base
            else:
                runtime_addr = parsed
                if r_base is not None and parsed >= r_base:
                    rva = parsed - r_base
        else:
            kind = "export"
            symbol = target

        if kind in ("export", "symbol", "module_export") and not symbol:
            raise ValueError(f"Hook {target!r} has empty symbol/export name.")

        if rva is not None:
            if static_addr is None and s_base is not None:
                static_addr = s_base + rva
            if runtime_addr is None and r_base is not None:
                runtime_addr = r_base + rva

        hook_id = str(entry.get("id") or f"h{idx}_{re.sub(r'[^A-Za-z0-9_]+', '_', target)[:32]}")
        normalized.append({
            "id": hook_id,
            "target": target,
            "kind": kind,
            "module": mod,
            "symbol": symbol,
            "rva": hex(rva) if rva is not None else None,
            "static_addr": hex(static_addr) if static_addr is not None else None,
            "runtime_addr": hex(runtime_addr) if runtime_addr is not None else None,
            "arg_count": arg_count,
            "arg_types": arg_types,
            "read_return": bool(entry.get("read_return", True)),
            "backtrace": bool(entry.get("backtrace", False)),
        })
    return normalized


def build_capture_agent_js(
    hooks: List[Dict[str, Any]],
    *,
    stalker_module: str = "",
    max_events: int = 2000,
    max_arg_preview: int = MAX_ARG_PREVIEW,
) -> str:
    """Build a parameterized Frida JS instrumentation script without raw JS interpolation."""
    cap_events = max(1, min(int(max_events), MAX_CAPTURE_EVENTS))
    cap_preview = max(16, min(int(max_arg_preview), 4096))
    config = {
        "hooks": hooks,
        "stalker_module": str(stalker_module or "").strip(),
        "max_events": cap_events,
        "max_arg_preview": cap_preview,
    }
    cfg_json = json.dumps(config, separators=(",", ":"))
    return (
        "'use strict';\n"
        f"var CONFIG = {cfg_json};\n"
        "var EVENT_COUNT = 0;\n"
        "var TRUNCATED_SENT = false;\n"
        "var COV_BLOCKS = {};\n"
        "var MODULE_BASES = {};\n"
        "function resolveModuleBase(modName) {\n"
        "  if (modName && MODULE_BASES[modName]) return MODULE_BASES[modName];\n"
        "  var mods = Process.enumerateModules();\n"
        "  var m = null;\n"
        "  if (modName) {\n"
        "    m = Process.findModuleByName(modName);\n"
        "  } else if (mods.length > 0) {\n"
        "    m = mods[0];\n"
        "  }\n"
        "  if (m) {\n"
        "    if (modName) MODULE_BASES[modName] = m;\n"
        "    return m;\n"
        "  }\n"
        "  return null;\n"
        "}\n"
        "function readArgVal(valPtr, kind) {\n"
        "  try {\n"
        "    if (kind === 'int') return valPtr.toInt32();\n"
        "    if (kind === 'uint') return valPtr.toUInt32();\n"
        "    if (kind === 'utf8') return valPtr.isNull() ? null : String(valPtr.readUtf8String(CONFIG.max_arg_preview) || '').slice(0, CONFIG.max_arg_preview);\n"
        "    if (kind === 'utf16') return valPtr.isNull() ? null : String(valPtr.readUtf16String(CONFIG.max_arg_preview) || '').slice(0, CONFIG.max_arg_preview);\n"
        "    if (kind === 'ansi') return valPtr.isNull() ? null : String(valPtr.readAnsiString(CONFIG.max_arg_preview) || '').slice(0, CONFIG.max_arg_preview);\n"
        "    if (kind === 'bytes') {\n"
        "      if (valPtr.isNull()) return null;\n"
        "      var buf = valPtr.readByteArray(Math.min(64, CONFIG.max_arg_preview));\n"
        "      if (!buf) return null;\n"
        "      var u8 = new Uint8Array(buf);\n"
        "      var hex = [];\n"
        "      for (var i = 0; i < u8.length; i++) hex.push(('0' + u8[i].toString(16)).slice(-2));\n"
        "      return hex.join('');\n"
        "    }\n"
        "    return valPtr.toString();\n"
        "  } catch (e) {\n"
        "    return valPtr.toString();\n"
        "  }\n"
        "}\n"
        "function emitEvent(ev) {\n"
        "  if (EVENT_COUNT >= CONFIG.max_events) {\n"
        "    if (!TRUNCATED_SENT) { TRUNCATED_SENT = true; send({type: 'truncated', max_events: CONFIG.max_events}); }\n"
        "    return;\n"
        "  }\n"
        "  EVENT_COUNT += 1;\n"
        "  ev.seq = EVENT_COUNT;\n"
        "  send({type: 'event', event: ev});\n"
        "}\n"
        "function findExport(modName, symName) {\n"
        "  if (modName) {\n"
        "    var m = Process.findModuleByName(modName);\n"
        "    if (m && typeof m.findExportByName === 'function') return m.findExportByName(symName);\n"
        "    if (typeof Module.findExportByName === 'function') return Module.findExportByName(modName, symName);\n"
        "    return null;\n"
        "  }\n"
        "  if (typeof Module.findGlobalExportByName === 'function') return Module.findGlobalExportByName(symName);\n"
        "  if (typeof Module.findExportByName === 'function') return Module.findExportByName(null, symName);\n"
        "  return null;\n"
        "}\n"
        "function resolveHookAddress(h) {\n"
        "  if (h.runtime_addr) return ptr(h.runtime_addr);\n"
        "  if (h.rva) {\n"
        "    var m = resolveModuleBase(h.module || '');\n"
        "    if (m) return m.base.add(ptr(h.rva));\n"
        "  }\n"
        "  if (h.kind === 'module_export') return findExport(h.module || '', h.symbol);\n"
        "  if (h.kind === 'export') return findExport(h.module || '', h.symbol);\n"
        "  if (h.kind === 'symbol') {\n"
        "    try { return DebugSymbol.fromName(h.symbol).address; } catch (e) { return null; }\n"
        "  }\n"
        "  return null;\n"
        "}\n"
        "CONFIG.hooks.forEach(function (h) {\n"
        "  var addr = resolveHookAddress(h);\n"
        "  if (!addr || addr.isNull()) {\n"
        "    send({type: 'hook_error', hook_id: h.id, target: h.target, error: 'Could not resolve target address'});\n"
        "    return;\n"
        "  }\n"
        "  var resolvedMod = '';\n"
        "  var resolvedRva = h.rva;\n"
        "  try {\n"
        "    var mObj = Process.findModuleByAddress(addr);\n"
        "    if (mObj) {\n"
        "      if (mObj.name) resolvedMod = mObj.name;\n"
        "      if (!resolvedRva && mObj.base) resolvedRva = addr.sub(mObj.base).toString();\n"
        "    }\n"
        "  } catch (e) {}\n"
        "  if (!resolvedMod) resolvedMod = h.module || '';\n"
        "  try {\n"
        "    Interceptor.attach(addr, {\n"
        "      onEnter: function (args) {\n"
        "        var parsed = [];\n"
        "        for (var i = 0; i < h.arg_count; i++) parsed.push(readArgVal(args[i], h.arg_types[i] || 'ptr'));\n"
        "        var bt = null;\n"
        "        if (h.backtrace) {\n"
        "          try { bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 8).map(function (p) { return p.toString(); }); } catch (e) { bt = null; }\n"
        "        }\n"
        "        this._ghydraCall = {ts_ms: Date.now(), tid: Process.getCurrentThreadId(), hook_id: h.id, target: h.target, module: resolvedMod || null, addr: addr.toString(), rva: resolvedRva, args: parsed, backtrace: bt};\n"
        "        if (!h.read_return) {\n"
        "          this._ghydraCall.phase = 'enter';\n"
        "          emitEvent(this._ghydraCall);\n"
        "        }\n"
        "      },\n"
        "      onLeave: function (retval) {\n"
        "        if (!h.read_return || !this._ghydraCall) return;\n"
        "        this._ghydraCall.phase = 'complete';\n"
        "        this._ghydraCall.retval = retval ? retval.toString() : null;\n"
        "        emitEvent(this._ghydraCall);\n"
        "      }\n"
        "    });\n"
        "    send({type: 'hook_ready', hook_id: h.id, target: h.target, module: resolvedMod || null, addr: addr.toString()});\n"
        "  } catch (e) {\n"
        "    send({type: 'hook_error', hook_id: h.id, target: h.target, error: String(e)});\n"
        "  }\n"
        "});\n"
        "if (CONFIG.stalker_module) {\n"
        "  var sm = resolveModuleBase(CONFIG.stalker_module);\n"
        "  if (sm) {\n"
        "    var baseAddr = sm.base;\n"
        "    var endAddr = baseAddr.add(sm.size);\n"
        "    Process.enumerateThreads().slice(0, 8).forEach(function (th) {\n"
        "      try {\n"
        "        Stalker.follow(th.id, {\n"
        "          events: {compile: true},\n"
        "          onReceive: function (events) {\n"
        "            Stalker.parse(events, {annotate: false}).forEach(function (ev) {\n"
        "              var p = ptr(ev[0]);\n"
        "              if (p.compare(baseAddr) >= 0 && p.compare(endAddr) < 0) COV_BLOCKS[p.sub(baseAddr).toString()] = 1;\n"
        "            });\n"
        "          }\n"
        "        });\n"
        "      } catch (e) {}\n"
        "    });\n"
        "  }\n"
        "}\n"
        "rpc.exports = { getCoverage: function () { return Object.keys(COV_BLOCKS); } };\n"
    )


def summarize_capture(capture: Dict[str, Any]) -> Dict[str, Any]:
    """Build deterministic statistics for a captured Frida session."""
    events = capture.get("events") if isinstance(capture.get("events"), list) else []
    call_counts: Dict[str, int] = {}
    threads = set()
    observed_strings: List[str] = []
    seen_strings = set()
    min_ts: Optional[int] = None
    max_ts: Optional[int] = None

    for ev in events:
        if not isinstance(ev, dict):
            continue
        tgt = str(ev.get("target") or ev.get("hook_id") or "?")
        call_counts[tgt] = call_counts.get(tgt, 0) + 1
        if ev.get("tid") is not None:
            threads.add(ev["tid"])
        ts = ev.get("ts_ms")
        if isinstance(ts, (int, float)) and not isinstance(ts, bool):
            ts_int = int(ts)
            min_ts = ts_int if min_ts is None else min(min_ts, ts_int)
            max_ts = ts_int if max_ts is None else max(max_ts, ts_int)
        for arg in (ev.get("args") or []):
            if isinstance(arg, str) and arg and not arg.startswith("0x") and len(observed_strings) < MAX_OBSERVED_STRINGS:
                clean = arg[:MAX_ARG_PREVIEW]
                if clean not in seen_strings:
                    seen_strings.add(clean)
                    observed_strings.append(clean)

    cov = capture.get("coverage_rvas") if isinstance(capture.get("coverage_rvas"), list) else []
    return {
        "event_count": len(events),
        "truncated": bool(capture.get("truncated")),
        "unique_hooks": len(call_counts),
        "call_counts": call_counts,
        "unique_threads": len(threads),
        "coverage_block_count": len(set(str(x) for x in cov)),
        "duration_ms": (max_ts - min_ts) if (min_ts is not None and max_ts is not None) else 0,
        "observed_strings": observed_strings,
    }


def compare_process_captures(capture_a: Dict[str, Any], capture_b: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two Frida process captures (hooks called, call counts, return values, coverage)."""
    sum_a = summarize_capture(capture_a)
    sum_b = summarize_capture(capture_b)
    counts_a = sum_a["call_counts"]
    counts_b = sum_b["call_counts"]
    keys_a = set(counts_a)
    keys_b = set(counts_b)
    only_in_a = sorted(keys_a - keys_b)
    only_in_b = sorted(keys_b - keys_a)
    deltas = []
    for k in sorted(keys_a | keys_b):
        ca = counts_a.get(k, 0)
        cb = counts_b.get(k, 0)
        if ca != cb:
            deltas.append({"target": k, "count_a": ca, "count_b": cb, "delta": cb - ca})

    def _ret_map(cap: Dict[str, Any]) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for ev in (cap.get("events") or []):
            if not isinstance(ev, dict) or ev.get("retval") is None:
                continue
            tgt = str(ev.get("target") or ev.get("hook_id") or "?")
            vals = out.setdefault(tgt, [])
            rv = str(ev.get("retval"))
            if rv not in vals and len(vals) < 10:
                vals.append(rv)
        return out

    rets_a = _ret_map(capture_a)
    rets_b = _ret_map(capture_b)
    retval_diffs = []
    for k in sorted(keys_a & keys_b):
        va = rets_a.get(k, [])
        vb = rets_b.get(k, [])
        if va != vb and len(retval_diffs) < MAX_COMPARISON_DIFFS:
            retval_diffs.append({"target": k, "retvals_a": va, "retvals_b": vb})

    def _arg_map(cap: Dict[str, Any]) -> Dict[str, List[Any]]:
        out: Dict[str, List[Any]] = {}
        for ev in (cap.get("events") or []):
            if not isinstance(ev, dict):
                continue
            tgt = str(ev.get("target") or ev.get("hook_id") or "?")
            vals = out.setdefault(tgt, [])
            sample = list(ev.get("args") or [])
            if sample and sample not in vals and len(vals) < 5:
                vals.append(sample)
        return out

    args_a = _arg_map(capture_a)
    args_b = _arg_map(capture_b)
    arg_diffs = []
    for k in sorted(keys_a & keys_b):
        aa = args_a.get(k, [])
        ab = args_b.get(k, [])
        if aa != ab and len(arg_diffs) < MAX_COMPARISON_DIFFS:
            arg_diffs.append({"target": k, "samples_a": aa, "samples_b": ab})

    cov_a = set(str(x).lower() for x in (capture_a.get("coverage_rvas") or []))
    cov_b = set(str(x).lower() for x in (capture_b.get("coverage_rvas") or []))
    return {
        "capture_a": str(capture_a.get("id") or capture_a.get("target") or "a"),
        "capture_b": str(capture_b.get("id") or capture_b.get("target") or "b"),
        "summary_a": sum_a,
        "summary_b": sum_b,
        "only_in_a": only_in_a,
        "only_in_b": only_in_b,
        "call_count_deltas": deltas[:MAX_COMPARISON_DIFFS],
        "retval_diffs": retval_diffs,
        "arg_diffs": arg_diffs,
        "coverage_only_a": sorted(cov_a - cov_b)[:MAX_COMPARISON_DIFFS],
        "coverage_only_b": sorted(cov_b - cov_a)[:MAX_COMPARISON_DIFFS],
    }


def _normalize_module_identity(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parts = [p for p in re.split(r"[/\\]+", text) if p]
    return (parts[-1] if parts else text).lower()


def _module_matches_program(event_module: str, target_identities: set[str]) -> bool:
    ev_norm = _normalize_module_identity(event_module)
    if not ev_norm or not target_identities:
        return False
    if ev_norm in target_identities:
        return True
    for tgt in target_identities:
        if "." not in ev_norm and tgt.startswith(ev_norm + "."):
            return True
        if "." not in tgt and ev_norm.startswith(tgt + "."):
            return True
    return False


def correlate_capture_with_static(
    capture: Dict[str, Any],
    ghidra_image_base: Any,
    ghidra_functions: Optional[List[Dict[str, Any]]] = None,
    *,
    program_name: str = "",
    executable_path: str = "",
) -> Dict[str, Any]:
    """Translate captured runtime hooks and Stalker blocks onto Ghidra static addresses."""
    g_base = parse_frida_ea(ghidra_image_base)
    if g_base is None:
        raise ValueError(f"Invalid ghidra_image_base {ghidra_image_base!r}.")

    fn_ranges: List[tuple[int, int, str]] = []
    fn_by_ea: Dict[int, str] = {}
    for fn in (ghidra_functions or []):
        if not isinstance(fn, dict) or fn.get("isExternal") is True:
            continue
        ea = parse_frida_ea(fn.get("address") if fn.get("address") is not None else fn.get("addr"))
        if ea is None:
            continue
        name = str(fn.get("name") or hex(ea))
        fn_by_ea[ea] = name
        raw_sz = fn.get("size")
        sz = parse_frida_ea(raw_sz) if isinstance(raw_sz, str) else (int(raw_sz) if isinstance(raw_sz, int) and not isinstance(raw_sz, bool) and raw_sz > 0 else 0)
        if sz and sz > 0:
            fn_ranges.append((ea, ea + sz, name))

    def _lookup_fn(static_ea: int) -> str:
        if static_ea in fn_by_ea:
            return fn_by_ea[static_ea]
        for start, end, nm in fn_ranges:
            if start <= static_ea < end:
                return nm
        return ""

    target_identities = {
        ident
        for ident in (_normalize_module_identity(program_name), _normalize_module_identity(executable_path))
        if ident
    }
    capture_module = str(capture.get("module_name") or "").strip()
    capture_mod_norm = _normalize_module_identity(capture_module)
    capture_mod_set = {capture_mod_norm} if capture_mod_norm else set()

    hook_module_by_id: Dict[str, str] = {}
    target_modules: Dict[str, set[str]] = {}
    for hk in (capture.get("hooks") or []):
        if not isinstance(hk, dict):
            continue
        hid = str(hk.get("id") or "").strip()
        htgt = str(hk.get("target") or "").strip()
        hmod = str(hk.get("module") or "").strip()
        if not hmod and "!" in htgt:
            hmod = htgt.split("!", 1)[0].strip()
        if hid and hmod:
            hook_module_by_id[hid] = hmod
        if htgt and hmod:
            hmod_norm = _normalize_module_identity(hmod)
            if hmod_norm:
                target_modules.setdefault(htgt, set()).add(hmod_norm)

    hook_module_by_target: Dict[str, str] = {}
    for hk in (capture.get("hooks") or []):
        if not isinstance(hk, dict):
            continue
        htgt = str(hk.get("target") or "").strip()
        hmod = str(hk.get("module") or "").strip()
        if not hmod and "!" in htgt:
            hmod = htgt.split("!", 1)[0].strip()
        if htgt and hmod and len(target_modules.get(htgt, ())) == 1 and htgt not in hook_module_by_target:
            hook_module_by_target[htgt] = hmod

    mod_base = parse_frida_ea(capture.get("runtime_module_base"))

    effective_modules: set[str] = set()
    fired_hook_ids: set[str] = set()
    for ev in (capture.get("events") or []):
        if not isinstance(ev, dict):
            continue
        ev_tgt = str(ev.get("target") or "").strip()
        ev_hid = str(ev.get("hook_id") or "").strip()
        if ev_hid:
            fired_hook_ids.add(ev_hid)
        ev_mod = str(ev.get("module") or "").strip()
        if not ev_mod and ev_hid:
            ev_mod = hook_module_by_id.get(ev_hid, "")
        if not ev_mod and "!" in ev_tgt:
            ev_mod = ev_tgt.split("!", 1)[0].strip()
        if not ev_mod and ev_tgt:
            ev_mod = hook_module_by_target.get(ev_tgt, "")
        ev_mod_norm_pre = _normalize_module_identity(ev_mod)
        if ev_mod_norm_pre:
            effective_modules.add(ev_mod_norm_pre)
    for hk in (capture.get("hooks") or []):
        if not isinstance(hk, dict):
            continue
        hid = str(hk.get("id") or "").strip()
        if hid and hid in fired_hook_ids:
            continue
        htgt = str(hk.get("target") or "").strip()
        hmod = str(hk.get("module") or "").strip()
        if not hmod and "!" in htgt:
            hmod = htgt.split("!", 1)[0].strip()
        hmod_norm = _normalize_module_identity(hmod)
        if hmod_norm:
            effective_modules.add(hmod_norm)

    single_module_capture = (
        not capture_mod_set
        and not target_identities
        and len(effective_modules) <= 1
    )

    grouped: Dict[tuple[int, str], Dict[str, Any]] = {}
    skipped_other_modules = 0
    skipped_modules: set[str] = set()
    for ev in (capture.get("events") or []):
        if not isinstance(ev, dict):
            continue
        ev_tgt = str(ev.get("target") or "").strip()
        ev_hid = str(ev.get("hook_id") or "").strip()
        ev_module = str(ev.get("module") or "").strip()
        if not ev_module and ev_hid:
            ev_module = hook_module_by_id.get(ev_hid, "")
        if not ev_module and "!" in ev_tgt:
            ev_module = ev_tgt.split("!", 1)[0].strip()
        if not ev_module and ev_tgt:
            ev_module = hook_module_by_target.get(ev_tgt, "")
        ambiguous_target = bool(ev_tgt and len(target_modules.get(ev_tgt, ())) > 1)
        if not ev_module and not ambiguous_target:
            ev_module = capture_module
        ev_mod_norm = _normalize_module_identity(ev_module)

        if target_identities and (
            (ev_mod_norm and not _module_matches_program(ev_module, target_identities))
            or (ambiguous_target and not ev_mod_norm)
        ):
            skipped_other_modules += 1
            if ev_module:
                skipped_modules.add(ev_module)
            continue

        rva = parse_frida_ea(ev.get("rva"))
        if rva is None and mod_base is not None:
            can_use_cap_base = (
                (not ev_mod_norm and not ambiguous_target)
                or (capture_mod_set and _module_matches_program(ev_module, capture_mod_set))
                or (target_identities and _module_matches_program(ev_module, target_identities))
                or (single_module_capture and not ambiguous_target)
            )
            rt = parse_frida_ea(ev.get("addr"))
            if rt is not None:
                if not can_use_cap_base and ev_mod_norm:
                    skipped_other_modules += 1
                    skipped_modules.add(ev_module)
                    continue
                if can_use_cap_base and rt >= mod_base:
                    rva = rt - mod_base
        if rva is None:
            continue
        static_ea = g_base + rva
        slot = grouped.setdefault((static_ea, ev_mod_norm), {
            "static_addr": hex(static_ea),
            "rva": hex(rva),
            "module": ev_module,
            "target": str(ev.get("target") or ""),
            "function": _lookup_fn(static_ea),
            "call_count": 0,
            "sample_retvals": [],
            "sample_args": [],
        })
        slot["call_count"] += 1
        rv = ev.get("retval")
        if rv is not None and str(rv) not in slot["sample_retvals"] and len(slot["sample_retvals"]) < 5:
            slot["sample_retvals"].append(str(rv))
        args = ev.get("args") or []
        if args and len(slot["sample_args"]) < 3 and args not in slot["sample_args"]:
            slot["sample_args"].append(args)

    ann_rows: List[Dict[str, Any]] = []
    for key in sorted(grouped):
        slot = grouped[key]
        parts = [f"Frida observed {slot['call_count']}x"]
        if slot["target"]:
            parts.append(f"hook={slot['target']}")
        show_mod = bool(slot["module"]) and (
            "!" not in slot["target"]
            or _normalize_module_identity(slot["target"].split("!", 1)[0])
            != _normalize_module_identity(slot["module"])
        )
        if show_mod:
            parts.append(f"mod={slot['module']}")
        if slot["sample_args"]:
            parts.append(f"args={json.dumps(slot['sample_args'][0], default=str)[:120]}")
        if slot["sample_retvals"]:
            parts.append(f"ret={','.join(slot['sample_retvals'][:3])}")
        comment = " | ".join(parts)
        ann_rows.append({
            "static_addr": slot["static_addr"],
            "rva": slot["rva"],
            "module": slot["module"],
            "function": slot["function"],
            "call_count": slot["call_count"],
            "comment": comment,
        })

    stalker_mod = str(capture.get("stalker_module") or capture_module or "").strip()
    stalker_matches = True
    if target_identities and stalker_mod and not _module_matches_program(stalker_mod, target_identities):
        stalker_matches = False
        if capture.get("coverage_rvas"):
            skipped_modules.add(stalker_mod)

    cov_static: List[str] = []
    if stalker_matches:
        for raw_rva in (capture.get("coverage_rvas") or []):
            rva = parse_frida_ea(raw_rva)
            if rva is not None:
                cov_static.append(hex(g_base + rva))

    return {
        "capture_id": str(capture.get("id") or ""),
        "program_name": str(program_name or ""),
        "ghidra_image_base": hex(g_base),
        "runtime_module_base": hex(mod_base) if mod_base is not None else None,
        "matched_annotations": len(ann_rows),
        "annotations": ann_rows,
        "skipped_other_modules": skipped_other_modules,
        "skipped_modules": sorted(skipped_modules),
        "coverage_block_count": len(set(cov_static)),
        "coverage_static_addrs": sorted(set(cov_static))[:200],
    }
