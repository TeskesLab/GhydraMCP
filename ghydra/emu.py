"""Opt-in Unicorn/Qiling CPU micro-emulator sandbox driver.

Executes bounded code slices or Ghidra functions inside an isolated Unicorn VM
without touching the host OS, recovering decoded strings, return values, dirty
memory buffers, and dynamic register/indirect-call transitions.

Disabled by default. Enable with ``GHYDRA_EMU=1`` or
``{"emu": {"enabled": true}}`` in ``~/.ghydra/config.json``.
"""

from __future__ import annotations

import importlib
import math
import os
import time
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from .core import emu_core as core_emu
from .utils.validators import truthy

ENV_ENABLED = "GHYDRA_EMU"
ENV_MAX_STEPS = "GHYDRA_EMU_MAX_STEPS"
ENV_TIMEOUT = "GHYDRA_EMU_TIMEOUT"
ENV_BACKEND = "GHYDRA_EMU_BACKEND"


class EmuError(Exception):
    """Typed failure inside the CPU micro-emulator driver."""

    def __init__(self, message: str, code: str = "EMU_ERROR", details: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


def resolve_config(section: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve effective emulator settings (config file takes precedence over env)."""
    cfg = dict(section or {})
    if "enabled" in cfg and cfg["enabled"] is not None:
        enabled = truthy(cfg["enabled"])
    elif os.environ.get(ENV_ENABLED) is not None:
        enabled = truthy(os.environ.get(ENV_ENABLED))
    else:
        enabled = False

    raw_steps = cfg.get("max_steps") or os.environ.get(ENV_MAX_STEPS) or core_emu.MAX_EMU_STEPS
    try:
        max_steps = max(1, min(int(raw_steps), core_emu.MAX_EMU_STEPS)) if not isinstance(raw_steps, bool) else core_emu.MAX_EMU_STEPS
    except (TypeError, ValueError):
        max_steps = core_emu.MAX_EMU_STEPS

    raw_t = cfg.get("timeout_sec") or os.environ.get(ENV_TIMEOUT) or core_emu.MAX_EMU_TIMEOUT_SEC
    try:
        t_val = float(raw_t) if not isinstance(raw_t, bool) else core_emu.MAX_EMU_TIMEOUT_SEC
        timeout_sec = t_val if (math.isfinite(t_val) and 0 < t_val <= core_emu.MAX_EMU_TIMEOUT_SEC) else core_emu.MAX_EMU_TIMEOUT_SEC
    except (TypeError, ValueError):
        timeout_sec = core_emu.MAX_EMU_TIMEOUT_SEC

    backend = str(cfg.get("backend") or os.environ.get(ENV_BACKEND) or "auto").strip().lower() or "auto"
    return {
        "enabled": enabled,
        "max_steps": max_steps,
        "timeout_sec": timeout_sec,
        "backend": backend,
    }


def require_enabled(settings: Dict[str, Any]) -> None:
    if not settings.get("enabled"):
        raise EmuError(
            'Micro-emulator integration is disabled. Set GHYDRA_EMU=1 or {"emu": {"enabled": true}} in ~/.ghydra/config.json.',
            code="EMU_DISABLED",
        )


def check_emu_available() -> Dict[str, Any]:
    """Probe optional Unicorn, Qiling, and Capstone Python modules."""
    found: Dict[str, Any] = {}
    for name in ("unicorn", "qiling", "capstone"):
        try:
            mod = importlib.import_module(name)
            found[name] = {"available": True, "version": str(getattr(mod, "__version__", "unknown"))}
        except Exception as exc:  # noqa: BLE001
            found[name] = {"available": False, "detail": str(exc)}
    available = bool(found["unicorn"]["available"])
    return {
        "available": available,
        "backends": found,
        "detail": (
            f"unicorn {found['unicorn'].get('version')}"
            if available
            else "unicorn Python package unavailable; install with `pip install unicorn`"
        ),
    }


def _import_unicorn():
    try:
        return importlib.import_module("unicorn")
    except Exception as exc:  # noqa: BLE001
        raise EmuError(
            f"Unicorn engine is not installed ({exc}); install with `pip install unicorn`.",
            code="EMU_MISSING",
        ) from exc


def _uc_arch_mode(uc_mod: Any, arch_info: Dict[str, Any]) -> tuple[int, int]:
    canon = arch_info["arch"]
    big = arch_info["endian"] == "be"
    try:
        if canon == "x86":
            return uc_mod.UC_ARCH_X86, uc_mod.UC_MODE_32
        if canon == "x86_64":
            return uc_mod.UC_ARCH_X86, uc_mod.UC_MODE_64
        if canon == "arm":
            return uc_mod.UC_ARCH_ARM, uc_mod.UC_MODE_ARM | (getattr(uc_mod, "UC_MODE_BIG_ENDIAN", 0) if big else 0)
        if canon == "arm_thumb":
            return uc_mod.UC_ARCH_ARM, uc_mod.UC_MODE_THUMB | (getattr(uc_mod, "UC_MODE_BIG_ENDIAN", 0) if big else 0)
        if canon == "arm64":
            return uc_mod.UC_ARCH_ARM64, getattr(uc_mod, "UC_MODE_ARM", 0)
        if canon == "mips32":
            return uc_mod.UC_ARCH_MIPS, uc_mod.UC_MODE_MIPS32 | (getattr(uc_mod, "UC_MODE_BIG_ENDIAN", 0) if big else getattr(uc_mod, "UC_MODE_LITTLE_ENDIAN", 0))
        if canon == "mips64":
            return uc_mod.UC_ARCH_MIPS, uc_mod.UC_MODE_MIPS64 | (getattr(uc_mod, "UC_MODE_BIG_ENDIAN", 0) if big else getattr(uc_mod, "UC_MODE_LITTLE_ENDIAN", 0))
        if canon in ("riscv32", "riscv64"):
            mode = uc_mod.UC_MODE_RISCV32 if canon == "riscv32" else uc_mod.UC_MODE_RISCV64
            return uc_mod.UC_ARCH_RISCV, mode
    except AttributeError as exc:
        raise EmuError(f"Unicorn build missing constants for {canon!r}: {exc}", code="EMU_UNSUPPORTED_ARCH") from exc
    raise EmuError(f"Unsupported architecture {canon!r}.", code="EMU_UNSUPPORTED_ARCH")


def _reg_constant(uc_mod: Any, arch_canon: str, reg_name: str) -> Optional[int]:
    r_up = reg_name.strip().upper()
    if arch_canon in ("x86", "x86_64"):
        mod_name = "unicorn.x86_const"
        prefix = "UC_X86_REG_"
    elif arch_canon in ("arm", "arm_thumb"):
        mod_name = "unicorn.arm_const"
        prefix = "UC_ARM_REG_"
    elif arch_canon == "arm64":
        mod_name = "unicorn.arm64_const"
        prefix = "UC_ARM64_REG_"
    elif arch_canon in ("mips32", "mips64"):
        mod_name = "unicorn.mips_const"
        prefix = "UC_MIPS_REG_"
    elif arch_canon in ("riscv32", "riscv64"):
        mod_name = "unicorn.riscv_const"
        prefix = "UC_RISCV_REG_"
    else:
        return None
    try:
        c_mod = importlib.import_module(mod_name)
    except Exception:  # noqa: BLE001
        c_mod = uc_mod
    return getattr(c_mod, f"{prefix}{r_up}", getattr(uc_mod, f"{prefix}{r_up}", None))


def _page_align(addr: int, size: int) -> tuple[int, int]:
    page = 0x1000
    aligned_start = addr & ~(page - 1)
    aligned_end = ((addr + max(1, size) + page - 1) & ~(page - 1))
    return aligned_start, aligned_end - aligned_start


def emulate_bytes(
    code_hex: Any,
    arch: str,
    base_addr: Any,
    *,
    end_addr: Any = None,
    regs: Any = None,
    mem_writes: Any = None,
    args: Any = None,
    max_steps: int = 10000,
    timeout_sec: float = 5.0,
    os_hint: str = "",
    watch_regs: Optional[List[str]] = None,
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Emulate machine code bytes in an isolated Unicorn VM and recover strings/values."""
    cfg = resolve_config(settings)
    require_enabled(cfg)
    try:
        req = core_emu.validate_emu_request(
            code_hex,
            arch,
            base_addr,
            end_addr=end_addr,
            regs=regs,
            mem_writes=mem_writes,
            args=args,
            max_steps=min(int(max_steps), int(cfg["max_steps"])) if not isinstance(max_steps, bool) else max_steps,
            timeout_sec=min(float(timeout_sec), float(cfg["timeout_sec"])) if not isinstance(timeout_sec, bool) else timeout_sec,
            os_hint=os_hint,
        )
    except ValueError as exc:
        msg = str(exc)
        if "Unsupported" in msg:
            code = "EMU_UNSUPPORTED_ARCH"
        elif (
            "emulator argument bound" in msg
            or "emulator mapped-byte budget" in msg
            or ("Argument value " in msg and "out of range for " in msg)
        ):
            code = "EMU_INVALID_INPUT"
        else:
            code = "EMU_ERROR"
        raise EmuError(msg, code=code) from exc

    uc_mod = _import_unicorn()
    uc_arch, uc_mode = _uc_arch_mode(uc_mod, req["arch"])
    canon = req["arch"]["arch"]
    ptr_size = req["arch"]["ptr_size"]
    endian_str = "big" if req["arch"]["endian"] == "be" else "little"

    try:
        mu = uc_mod.Uc(uc_arch, uc_mode)
    except Exception as exc:  # noqa: BLE001
        raise EmuError(f"Failed to initialize Unicorn VM for {canon}: {exc}", code="EMU_ERROR") from exc

    mapped: List[tuple[int, int]] = []

    def _ensure_mapped(addr: int, size: int) -> None:
        p_start, p_len = _page_align(addr, size)
        p_end = p_start + p_len
        for m_s, m_e in mapped:
            if p_start >= m_s and p_end <= m_e:
                return
        # Map uncovered page spans conservatively page by page to avoid overlap errors.
        cur = p_start
        while cur < p_end:
            covered = any(m_s <= cur < m_e for m_s, m_e in mapped)
            if not covered:
                mu.mem_map(cur, 0x1000)
                mapped.append((cur, cur + 0x1000))
            cur += 0x1000

    base_ea = req["base_addr"]
    code_bytes = req["code_bytes"]
    _ensure_mapped(base_ea, max(len(code_bytes), 0x1000))
    mu.mem_write(base_ea, code_bytes)

    # Map stack and return sentinel page
    _ensure_mapped(core_emu.DEFAULT_STACK_ADDR, core_emu.DEFAULT_STACK_SIZE)
    _ensure_mapped(core_emu.EMU_RETURN_SENTINEL, 0x1000)
    sp_top = core_emu.DEFAULT_STACK_ADDR + core_emu.DEFAULT_STACK_SIZE - 0x200
    sp_reg_id = _reg_constant(uc_mod, canon, req["cc"]["sp_reg"])
    if sp_reg_id is not None:
        mu.reg_write(sp_reg_id, sp_top)

    # Push return sentinel on stack for x86/x86_64 or set LR register for RISC
    if canon in ("x86", "x86_64"):
        sp_top -= ptr_size
        mu.mem_write(sp_top, core_emu.EMU_RETURN_SENTINEL.to_bytes(ptr_size, endian_str))
        if sp_reg_id is not None:
            mu.reg_write(sp_reg_id, sp_top)
    elif req["cc"]["lr_reg"]:
        lr_id = _reg_constant(uc_mod, canon, req["cc"]["lr_reg"])
        if lr_id is not None:
            mu.reg_write(lr_id, core_emu.EMU_RETURN_SENTINEL)

    # Write explicit memory regions
    for reg in req["mem_writes"]:
        _ensure_mapped(reg["address"], len(reg["bytes"]))
        mu.mem_write(reg["address"], reg["bytes"])

    # Allocate and write high-level function arguments on synthetic heap/regs
    heap_cursor = core_emu.DEFAULT_HEAP_ADDR
    allocated_buffers: List[tuple[int, int]] = []
    arg_values: List[int] = []
    for arg in req["args"]:
        if isinstance(arg, int) and not isinstance(arg, bool):
            arg_values.append(int(arg))
        elif isinstance(arg, str):
            data = arg.encode("utf-8") + b"\x00"
            _ensure_mapped(heap_cursor, max(len(data), 0x100))
            mu.mem_write(heap_cursor, data)
            allocated_buffers.append((heap_cursor, max(len(data), 0x100)))
            arg_values.append(heap_cursor)
            heap_cursor += max(0x1000, ((len(data) + 0xFFF) & ~0xFFF))
        elif isinstance(arg, dict):
            raw_hex = arg.get("bytes") or arg.get("data_hex") or ""
            try:
                buf_data = bytes.fromhex(str(raw_hex).replace("0x", "").strip()) if raw_hex else b""
            except ValueError as exc:
                raise EmuError(f"Invalid argument buffer hex: {exc}", code="EMU_INVALID_INPUT") from exc
            raw_out_len = arg.get("out_len")
            try:
                out_len = max(len(buf_data), int(raw_out_len) if raw_out_len is not None else 256)
            except (TypeError, ValueError) as exc:
                raise EmuError(f"Invalid argument out_len {raw_out_len!r}.", code="EMU_INVALID_INPUT") from exc
            if out_len < 1 or out_len > core_emu.MAX_EMU_ARG_BYTES:
                raise EmuError(
                    f"Argument buffer out_len {out_len} exceeds the emulator argument bound "
                    f"(1..{core_emu.MAX_EMU_ARG_BYTES}).",
                    code="EMU_INVALID_INPUT",
                )
            _ensure_mapped(heap_cursor, out_len)
            if buf_data:
                mu.mem_write(heap_cursor, buf_data)
            allocated_buffers.append((heap_cursor, out_len))
            arg_values.append(heap_cursor)
            heap_cursor += max(0x1000, ((out_len + 0xFFF) & ~0xFFF))
        else:
            parsed_val = core_emu.parse_emu_ea(arg)
            arg_values.append(parsed_val if parsed_val is not None else 0)

    arg_regs = req["cc"]["arg_regs"]
    bits = int(req["arch"]["bits"])
    for idx, val in enumerate(arg_values):
        try:
            encoded = core_emu.encode_word_arg(val, bits)
        except ValueError as exc:
            raise EmuError(str(exc), code="EMU_INVALID_INPUT") from exc
        if idx < len(arg_regs):
            rid = _reg_constant(uc_mod, canon, arg_regs[idx])
            if rid is not None:
                mu.reg_write(rid, encoded)
        elif req["cc"]["stack_args"]:
            slot = idx - len(arg_regs)
            offset = core_emu.stack_arg_offset(slot, req["cc"], canon, ptr_size)
            mu.mem_write(sp_top + offset, encoded.to_bytes(ptr_size, endian_str))

    for r_name, r_val in req["regs"].items():
        rid = _reg_constant(uc_mod, canon, r_name)
        if rid is not None:
            mu.reg_write(rid, r_val)

    watch_list = [str(w).strip().lower() for w in (watch_regs or []) if str(w).strip()]
    watch_ids = {w: _reg_constant(uc_mod, canon, w) for w in watch_list}

    steps = 0
    stop_reason = "completed"
    dirty_pages: Dict[int, tuple[int, int]] = {}
    trace_rows: List[Dict[str, Any]] = []
    start_ts = time.monotonic()
    deadline = start_ts + req["timeout_sec"]

    def _code_hook(uc_inst, addr, size, _user_data):
        nonlocal steps, stop_reason
        if time.monotonic() >= deadline:
            stop_reason = "timeout"
            uc_inst.emu_stop()
            return
        steps += 1
        if steps > req["max_steps"]:
            stop_reason = "step_limit"
            uc_inst.emu_stop()
            return
        if watch_list and len(trace_rows) < 200:
            snap: Dict[str, str] = {"pc": hex(addr)}
            for w_name, wid in watch_ids.items():
                if wid is not None:
                    try:
                        snap[w_name] = hex(uc_inst.reg_read(wid))
                    except Exception:  # noqa: BLE001
                        pass
            trace_rows.append(snap)
        if addr == core_emu.EMU_RETURN_SENTINEL:
            stop_reason = "returned"
            uc_inst.emu_stop()

    def _mem_write_hook(_uc_inst, _access, addr, size, _value, _user_data):
        if size <= 0:
            return
        p_s, p_len = _page_align(addr, size)
        cur = p_s
        while cur < p_s + p_len:
            old = dirty_pages.get(cur)
            lo = max(cur, addr) if old is None else min(old[0], max(cur, addr))
            hi = min(cur + 0x1000, addr + size) if old is None else max(old[1], min(cur + 0x1000, addr + size))
            dirty_pages[cur] = (lo, hi)
            cur += 0x1000

    uc_hook_code = getattr(uc_mod, "UC_HOOK_CODE", 4)
    uc_hook_mem_write = getattr(uc_mod, "UC_HOOK_MEM_WRITE", 2048)
    mu.hook_add(uc_hook_code, _code_hook)
    mu.hook_add(uc_hook_mem_write, _mem_write_hook)

    stop_ea = req["end_addr"] if req["end_addr"] is not None else (base_ea + len(code_bytes))
    start_pc = (base_ea | 1) if canon == "arm_thumb" else base_ea
    fault_detail = ""
    try:
        mu.emu_start(start_pc, stop_ea, timeout=int(req["timeout_sec"] * 1_000_000), count=req["max_steps"])
    except Exception as exc:  # noqa: BLE001
        stop_reason = "fault"
        fault_detail = str(exc)

    ret_name = req["cc"]["ret_reg"]
    ret_id = _reg_constant(uc_mod, canon, ret_name)
    ret_val = hex(mu.reg_read(ret_id)) if ret_id is not None else None
    pc_id = _reg_constant(uc_mod, canon, req["cc"]["pc_reg"])
    final_pc = hex(mu.reg_read(pc_id)) if pc_id is not None else None
    if stop_reason == "completed" and steps >= req["max_steps"]:
        final_pc_int = mu.reg_read(pc_id) if pc_id is not None else None
        if final_pc_int is not None and final_pc_int not in (
            req["end_addr"],
            core_emu.EMU_RETURN_SENTINEL,
            stop_ea,
        ):
            stop_reason = "step_limit"

    reg_snapshot: Dict[str, str] = {}
    for rn in sorted(set([ret_name, req["cc"]["sp_reg"], req["cc"]["pc_reg"], *req["regs"].keys(), *watch_list])):
        rid = _reg_constant(uc_mod, canon, rn)
        if rid is not None:
            try:
                reg_snapshot[rn] = hex(mu.reg_read(rid))
            except Exception:  # noqa: BLE001
                pass

    dirty_regions: List[Dict[str, Any]] = []
    mem_blobs: Dict[str, bytes] = {}
    for p_start in sorted(dirty_pages):
        lo, hi = dirty_pages[p_start]
        span = max(1, hi - lo)
        try:
            blob = bytes(mu.mem_read(lo, min(span, 4096)))
        except Exception:  # noqa: BLE001
            blob = b""
        mem_blobs[hex(lo)] = blob
        dirty_regions.append({"address": hex(lo), "size": len(blob), "hex_preview": blob[:64].hex()})
    for buf_addr, buf_len in allocated_buffers:
        try:
            mem_blobs.setdefault(hex(buf_addr), bytes(mu.mem_read(buf_addr, min(buf_len, 4096))))
        except Exception:  # noqa: BLE001
            pass

    decoded_strings = core_emu.extract_readable_strings(mem_blobs)
    result = {
        "arch": canon,
        "base_addr": hex(base_ea),
        "final_pc": final_pc,
        "stop_reason": stop_reason,
        "fault": fault_detail or None,
        "steps": steps,
        "return_reg": ret_name,
        "return_value": ret_val,
        "registers": reg_snapshot,
        "dirty_regions": dirty_regions[:50],
        "decoded_strings": decoded_strings,
        "trace": trace_rows,
    }
    result["summary"] = core_emu.summarize_emu_result(result)
    return result


def _read_ghidra_function_slice(ghidra_client: Any, address: str, max_bytes: int) -> tuple[str, str, str, str, str]:
    """Fetch languageId, resolved function address, name, hex bytes, and OS/ABI hint from Ghidra."""
    prog = ghidra_client.get("program")
    if not isinstance(prog, dict) or prog.get("success") is False or prog.get("error"):
        raise EmuError("Failed to read Ghidra /program metadata.", code="EMU_ERROR")
    pinfo = prog.get("result") if isinstance(prog.get("result"), dict) else prog
    lang = str(pinfo.get("languageId") or pinfo.get("architecture") or "").strip()
    if not lang:
        raise EmuError("Ghidra /program did not report languageId.", code="EMU_UNSUPPORTED_ARCH")

    fn_resp = ghidra_client.get(f"functions/{address}")
    fn_info = fn_resp.get("result") if isinstance(fn_resp, dict) and isinstance(fn_resp.get("result"), dict) else (fn_resp if isinstance(fn_resp, dict) else {})
    fn_name = str(fn_info.get("name") or address)
    fn_addr = str(fn_info.get("address") or address)
    ea = core_emu.parse_emu_ea(fn_addr)
    if ea is None:
        raise EmuError(f"Invalid Ghidra function address {fn_addr!r}.", code="EMU_ERROR")
    fn_size = int(fn_info.get("size") or 0) if isinstance(fn_info.get("size"), int) and not isinstance(fn_info.get("size"), bool) and fn_info.get("size") > 0 else int(max_bytes)
    read_len = max(16, min(fn_size, int(max_bytes)))

    mem = ghidra_client.get(f"memory/{quote(fn_addr, safe='')}", {"length": read_len, "format": "hex"})
    minfo = mem.get("result") if isinstance(mem, dict) and isinstance(mem.get("result"), dict) else (mem if isinstance(mem, dict) else {})
    hex_str = str(minfo.get("hexBytes") or minfo.get("hex") or minfo.get("bytes") or "").strip()
    if not hex_str:
        raise EmuError(f"Ghidra memory read returned no bytes at {hex(ea)}.", code="EMU_ERROR")
    os_hint = core_emu.infer_os_hint(pinfo, fn_info)
    return lang, hex(ea), fn_name, hex_str, os_hint


def emulate_ghidra_function(
    ghidra_client: Any,
    address: str,
    *,
    args: Any = None,
    regs: Any = None,
    mem_writes: Any = None,
    max_bytes: int = 4096,
    max_steps: int = 20000,
    timeout_sec: float = 5.0,
    apply_comment: bool = False,
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Pull bytes & arch from Ghidra for *address*, emulate in Unicorn, and optionally annotate."""
    cfg = resolve_config(settings)
    require_enabled(cfg)
    lang, fn_addr, fn_name, hex_str, os_hint = _read_ghidra_function_slice(ghidra_client, address, max_bytes)
    res = emulate_bytes(
        hex_str,
        lang,
        fn_addr,
        args=args,
        regs=regs,
        mem_writes=mem_writes,
        max_steps=max_steps,
        timeout_sec=timeout_sec,
        os_hint=os_hint,
        settings=cfg,
    )
    res["function"] = fn_name
    res["language_id"] = lang
    comment_applied = False
    if apply_comment and hasattr(ghidra_client, "patch"):
        strs = [s["text"] for s in (res.get("decoded_strings") or [])[:5]]
        note = f"Emu ({res['stop_reason']}, {res['steps']} steps): ret={res.get('return_value')}"
        if strs:
            note += f" | strings={strs!r}"
        patch_res = ghidra_client.patch(f"functions/{fn_addr}", {"comment": note})
        comment_applied = isinstance(patch_res, dict) and patch_res.get("success", True) is not False and not patch_res.get("error")
    res["comment_applied"] = comment_applied
    return res


def trace_ghidra_values(
    ghidra_client: Any,
    address: str,
    *,
    watch_regs: Optional[List[str]] = None,
    regs: Any = None,
    max_bytes: int = 4096,
    max_steps: int = 10000,
    timeout_sec: float = 5.0,
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Trace register state transitions across a Ghidra function slice inside Unicorn."""
    cfg = resolve_config(settings)
    require_enabled(cfg)
    lang, fn_addr, fn_name, hex_str, os_hint = _read_ghidra_function_slice(ghidra_client, address, max_bytes)
    cc = core_emu.calling_convention_for(lang, os_hint=os_hint)
    regs_to_watch = list(watch_regs or ([cc["ret_reg"], *cc["arg_regs"][:3]]))
    res = emulate_bytes(
        hex_str,
        lang,
        fn_addr,
        regs=regs,
        max_steps=max_steps,
        timeout_sec=timeout_sec,
        os_hint=os_hint,
        watch_regs=regs_to_watch,
        settings=cfg,
    )
    res["function"] = fn_name
    res["watched_registers"] = regs_to_watch
    return res
