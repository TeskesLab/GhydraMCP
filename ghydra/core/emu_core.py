"""Pure micro-emulator request validation, arch mapping, and string extraction (I1).

This module has no I/O, no Unicorn/Qiling imports, and no ``ghydra.*`` imports so
``scripts/gen_core.py`` generates an identical copy into ``bridge_mcp_hydra.py``.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Optional

MAX_EMU_STEPS = 100_000
MAX_EMU_TIMEOUT_SEC = 10.0
MAX_EMU_CODE_BYTES = 1_048_576
MAX_EMU_MEM_REGIONS = 32
MAX_EMU_ARG_BYTES = 1_048_576
MAX_EMU_TOTAL_MAPPED = 16 * 1024 * 1024
DEFAULT_STACK_ADDR = 0x7FFF_0000
DEFAULT_STACK_SIZE = 0x10000
DEFAULT_HEAP_ADDR = 0x2000_0000
EMU_RETURN_SENTINEL = 0x7FFF_F000

SUPPORTED_ARCHS = (
    "x86",
    "x86_64",
    "arm",
    "arm_thumb",
    "arm64",
    "mips32",
    "mips64",
    "riscv32",
    "riscv64",
)
_HEX_EA_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")
_NON_IMAGE_SPACES = frozenset({"external", "stack", "register", "const", "unique", "hash", "variable"})


def parse_emu_ea(value: Any) -> Optional[int]:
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


def normalize_arch(raw_arch: str) -> Dict[str, Any]:
    """Map short names or Ghidra language IDs (``x86:LE:64:default``) to arch metadata."""
    text = str(raw_arch or "").strip()
    if not text:
        raise ValueError("Target architecture is required.")
    lower = text.lower()

    if ":" in text:
        parts = [p.strip().lower() for p in text.split(":")]
        fam = parts[0] if len(parts) > 0 else ""
        endian = "be" if (len(parts) > 1 and parts[1] == "be") else "le"
        bits_tok = parts[2] if len(parts) > 2 else ""
        variant = parts[3] if len(parts) > 3 else ""
        if fam in ("x86", "x86_64"):
            is64 = bits_tok == "64"
            return {"arch": "x86_64" if is64 else "x86", "bits": 64 if is64 else 32, "endian": endian, "ptr_size": 8 if is64 else 4}
        if fam in ("aarch64", "arm64"):
            return {"arch": "arm64", "bits": 64, "endian": endian, "ptr_size": 8}
        if fam == "arm":
            is_thumb = "thumb" in lower
            return {"arch": "arm_thumb" if is_thumb else "arm", "bits": 32, "endian": endian, "ptr_size": 4}
        if fam == "mips":
            is64 = bits_tok == "64"
            return {"arch": "mips64" if is64 else "mips32", "bits": 64 if is64 else 32, "endian": endian, "ptr_size": 8 if is64 else 4}
        if fam in ("riscv", "risc-v"):
            is64 = bits_tok == "64"
            return {"arch": "riscv64" if is64 else "riscv32", "bits": 64 if is64 else 32, "endian": endian, "ptr_size": 8 if is64 else 4}
        raise ValueError(f"Unsupported Ghidra language ID {raw_arch!r} for emulation.")

    alias_map = {
        "x86": ("x86", 32, "le"),
        "i386": ("x86", 32, "le"),
        "x86_32": ("x86", 32, "le"),
        "x86_64": ("x86_64", 64, "le"),
        "x64": ("x86_64", 64, "le"),
        "amd64": ("x86_64", 64, "le"),
        "arm": ("arm", 32, "le"),
        "arm32": ("arm", 32, "le"),
        "arm_thumb": ("arm_thumb", 32, "le"),
        "thumb": ("arm_thumb", 32, "le"),
        "arm64": ("arm64", 64, "le"),
        "aarch64": ("arm64", 64, "le"),
        "mips": ("mips32", 32, "be"),
        "mips32": ("mips32", 32, "be"),
        "mipsbe": ("mips32", 32, "be"),
        "mipsel": ("mips32", 32, "le"),
        "mips64": ("mips64", 64, "be"),
        "mips64el": ("mips64", 64, "le"),
        "riscv32": ("riscv32", 32, "le"),
        "riscv64": ("riscv64", 64, "le"),
    }
    if lower in alias_map:
        canon, bits, endian = alias_map[lower]
        return {"arch": canon, "bits": bits, "endian": endian, "ptr_size": bits // 8}
    raise ValueError(f"Unsupported emulation architecture {raw_arch!r}; expected one of {SUPPORTED_ARCHS}.")


def calling_convention_for(arch: str, os_hint: str = "") -> Dict[str, Any]:
    """Return register-argument & ABI conventions for *arch* and optional *os_hint*."""
    norm = normalize_arch(arch)
    canon = norm["arch"]
    os_low = str(os_hint or "").strip().lower()
    if canon == "x86_64":
        is_win = "win" in os_low or "pe" in os_low
        if is_win:
            arg_regs = ["rcx", "rdx", "r8", "r9"]
        else:
            arg_regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
        return {"arg_regs": arg_regs, "ret_reg": "rax", "sp_reg": "rsp", "pc_reg": "rip", "lr_reg": "", "stack_args": True, "shadow_space": 32 if is_win else 0}
    if canon == "x86":
        return {"arg_regs": [], "ret_reg": "eax", "sp_reg": "esp", "pc_reg": "eip", "lr_reg": "", "stack_args": True}
    if canon == "arm64":
        return {"arg_regs": ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"], "ret_reg": "x0", "sp_reg": "sp", "pc_reg": "pc", "lr_reg": "x30", "stack_args": True}
    if canon in ("arm", "arm_thumb"):
        return {"arg_regs": ["r0", "r1", "r2", "r3"], "ret_reg": "r0", "sp_reg": "sp", "pc_reg": "pc", "lr_reg": "lr", "stack_args": True}
    if canon in ("mips32", "mips64"):
        return {"arg_regs": ["a0", "a1", "a2", "a3"], "ret_reg": "v0", "sp_reg": "sp", "pc_reg": "pc", "lr_reg": "ra", "stack_args": True}
    return {"arg_regs": ["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"], "ret_reg": "a0", "sp_reg": "sp", "pc_reg": "pc", "lr_reg": "ra", "stack_args": True}


def encode_word_arg(val: int, bits: int) -> int:
    """Validate an integer argument against *bits* width and encode as unsigned two's complement."""
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Expected integer argument, got {val!r}.")
    if bits <= 0:
        raise ValueError(f"Invalid architecture bit width {bits!r}.")
    lo = -(1 << (bits - 1))
    hi = (1 << bits) - 1
    if val < lo or val > hi:
        raise ValueError(f"Argument value {val} out of range for {bits}-bit word ({lo}..{hi}).")
    return val & hi


def stack_arg_offset(slot: int, cc: Dict[str, Any], arch: str, ptr_size: int) -> int:
    """Byte offset from the stack pointer for the *slot*-th spilled argument.

    A link-register ABI keeps the return address in ``lr``/``ra``, so the first
    spilled argument sits at ``sp`` itself. A stack-return-address ABI (x86/x64)
    has already pushed the sentinel there, so the arguments start one pointer on.
    """
    link_register = bool((cc or {}).get("lr_reg")) and str(arch or "") in (
        "arm",
        "arm_thumb",
        "arm64",
        "mips32",
        "mips64",
        "riscv32",
        "riscv64",
    )
    base = 0 if link_register else ptr_size + int((cc or {}).get("shadow_space") or 0)
    return base + max(0, int(slot)) * ptr_size


def infer_os_hint(program_info: Any, function_info: Any = None) -> str:
    """Derive an OS/ABI hint (for example ``'windows'``) from Ghidra metadata."""
    pinfo = program_info if isinstance(program_info, dict) else {}
    finfo = function_info if isinstance(function_info, dict) else {}
    tokens: List[str] = []
    for src, keys in (
        (pinfo, ("executableFormat", "format", "compiler", "compilerSpec", "compilerSpecId", "language", "languageId")),
        (finfo, ("callingConvention",)),
    ):
        for key in keys:
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                tokens.append(val.strip().lower())
    joined = " ".join(tokens)
    if any(
        marker in joined
        for marker in (
            "portable executable",
            "(pe)",
            "windows",
            "win64",
            "win32",
            "visual studio",
            ":windows",
            "__fastcall",
            "__stdcall",
            "__thiscall",
            "__vectorcall",
            "msabi",
        )
    ):
        return "windows"
    if any(word == "pe" for word in joined.replace("/", " ").replace(":", " ").split()):
        return "windows"
    return ""


def _decode_hex_blob(raw_hex: Any, *, field: str = "code_hex", allow_empty: bool = False) -> bytes:
    if isinstance(raw_hex, bool) or raw_hex is None:
        if allow_empty:
            return b""
        raise ValueError(f"{field} is required.")
    cleaned = re.sub(r"\s+", "", str(raw_hex))
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        if allow_empty:
            return b""
        raise ValueError(f"{field} must not be empty.")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid hex bytes in {field}: {exc}") from exc


def validate_emu_request(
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
) -> Dict[str, Any]:
    """Validate and normalize an emulation request into deterministic execution inputs."""
    import json
    arch_info = normalize_arch(arch)
    code_bytes = _decode_hex_blob(code_hex, field="code_hex")
    if len(code_bytes) > MAX_EMU_CODE_BYTES:
        raise ValueError(f"Code slice too large ({len(code_bytes)} bytes; max {MAX_EMU_CODE_BYTES}).")

    base_ea = parse_emu_ea(base_addr)
    if base_ea is None:
        raise ValueError(f"Invalid base_addr {base_addr!r}.")
    end_ea = None
    if end_addr not in (None, ""):
        end_ea = parse_emu_ea(end_addr)
        if end_ea is None:
            raise ValueError(f"Invalid end_addr {end_addr!r}.")

    if isinstance(max_steps, bool):
        raise ValueError(f"Invalid max_steps {max_steps!r}.")
    try:
        steps_int = int(max_steps)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid max_steps {max_steps!r}: {exc}") from exc
    if steps_int <= 0 or steps_int > MAX_EMU_STEPS:
        raise ValueError(f"max_steps {steps_int} out of range (1..{MAX_EMU_STEPS}).")

    if isinstance(timeout_sec, bool):
        raise ValueError(f"Invalid timeout_sec {timeout_sec!r}.")
    try:
        t_float = float(timeout_sec)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid timeout_sec {timeout_sec!r}: {exc}") from exc
    if not math.isfinite(t_float) or t_float <= 0 or t_float > MAX_EMU_TIMEOUT_SEC:
        raise ValueError(f"timeout_sec {timeout_sec!r} out of range (0..{MAX_EMU_TIMEOUT_SEC}].")

    parsed_regs: Dict[str, int] = {}
    raw_regs = regs
    if isinstance(raw_regs, str) and raw_regs.strip():
        try:
            raw_regs = json.loads(raw_regs)
        except ValueError as exc:
            raise ValueError(f"Invalid regs JSON: {exc}") from exc
    if raw_regs not in (None, ""):
        if not isinstance(raw_regs, dict):
            raise ValueError("regs must be a JSON object mapping register names to integer/hex values.")
        for k, v in raw_regs.items():
            r_name = str(k or "").strip().lower()
            if not r_name:
                continue
            val = parse_emu_ea(v)
            if val is None:
                raise ValueError(f"Invalid register value {v!r} for {r_name!r}.")
            parsed_regs[r_name] = val

    parsed_writes: List[Dict[str, Any]] = []
    raw_writes = mem_writes
    if isinstance(raw_writes, str) and raw_writes.strip():
        try:
            raw_writes = json.loads(raw_writes)
        except ValueError as exc:
            raise ValueError(f"Invalid mem_writes JSON: {exc}") from exc
    if raw_writes not in (None, ""):
        if not isinstance(raw_writes, list):
            raise ValueError("mem_writes must be a JSON list of {address, data_hex/text/size}.")
        if len(raw_writes) > MAX_EMU_MEM_REGIONS:
            raise ValueError(f"Too many memory regions ({len(raw_writes)}; max {MAX_EMU_MEM_REGIONS}).")
        for idx, region in enumerate(raw_writes):
            if not isinstance(region, dict):
                raise ValueError(f"Memory region #{idx} must be an object.")
            r_addr = parse_emu_ea(region.get("address") if region.get("address") is not None else region.get("addr"))
            if r_addr is None:
                raise ValueError(f"Memory region #{idx} missing valid address.")
            if region.get("data_hex") not in (None, ""):
                blob = _decode_hex_blob(region.get("data_hex"), field=f"mem_writes[{idx}].data_hex", allow_empty=True)
            elif region.get("text") is not None:
                blob = str(region.get("text")).encode("utf-8") + b"\x00"
            elif region.get("size") is not None:
                if isinstance(region["size"], bool) or int(region["size"]) <= 0 or int(region["size"]) > MAX_EMU_CODE_BYTES:
                    raise ValueError(f"Memory region #{idx} invalid size {region['size']!r}.")
                blob = b"\x00" * int(region["size"])
            else:
                raise ValueError(f"Memory region #{idx} requires data_hex, text, or size.")
            parsed_writes.append({"address": r_addr, "bytes": blob})

    parsed_args: List[Any] = []
    raw_args = args
    if isinstance(raw_args, str) and raw_args.strip():
        try:
            raw_args = json.loads(raw_args)
        except ValueError as exc:
            raise ValueError(f"Invalid args JSON: {exc}") from exc
    if raw_args not in (None, ""):
        if not isinstance(raw_args, list):
            raise ValueError("args must be a JSON list of ints, strings, or buffer specs.")
        if len(raw_args) > 12:
            raise ValueError("Too many function arguments (max 12).")
        parsed_args = list(raw_args)

    estimated_mapped = len(code_bytes) + sum(len(region['bytes']) for region in parsed_writes)
    for idx, arg in enumerate(parsed_args):
        if isinstance(arg, dict):
            out_len = arg.get("out_len")
            if out_len is not None and not isinstance(out_len, bool):
                try:
                    out_len_val = int(out_len)
                except (TypeError, ValueError) as exc:
                    raise ValueError(
                        f"args[{idx}].out_len is not an integer: {out_len!r}."
                    ) from exc
                if out_len_val < 1 or out_len_val > MAX_EMU_ARG_BYTES:
                    raise ValueError(
                        f"args[{idx}].out_len {out_len_val} exceeds the emulator argument bound "
                        f"(1..{MAX_EMU_ARG_BYTES})."
                    )
            raw_blob = arg.get("bytes") if arg.get("bytes") is not None else arg.get("data_hex")
            if isinstance(raw_blob, str):
                blob_len = len(raw_blob.strip()) // 2
                if blob_len > MAX_EMU_ARG_BYTES:
                    raise ValueError(
                        f"args[{idx}] bytes exceed the emulator argument bound ({MAX_EMU_ARG_BYTES} bytes)."
                    )
                estimated_mapped += max(blob_len, 0x100)
            elif isinstance(raw_blob, (bytes, bytearray)):
                if len(raw_blob) > MAX_EMU_ARG_BYTES:
                    raise ValueError(
                        f"args[{idx}] bytes exceed the emulator argument bound ({MAX_EMU_ARG_BYTES} bytes)."
                    )
                estimated_mapped += max(len(raw_blob), 0x100)
            text_val = arg.get("text")
            if isinstance(text_val, str):
                if len(text_val.encode("utf-8")) > MAX_EMU_ARG_BYTES:
                    raise ValueError(
                        f"args[{idx}] text exceeds the emulator argument bound ({MAX_EMU_ARG_BYTES} bytes)."
                    )
                estimated_mapped += max(len(text_val.encode("utf-8")) + 1, 0x100)
            estimated_mapped += max(0x1000, -(-max(1, int(out_len or 0)) // 0x1000) * 0x1000)
        elif isinstance(arg, int) and not isinstance(arg, bool):
            encode_word_arg(arg, arch_info["bits"])
        elif isinstance(arg, str):
            text_len = len(arg.encode("utf-8")) + 1
            if text_len > MAX_EMU_ARG_BYTES:
                raise ValueError(
                    f"args[{idx}] text exceeds the emulator argument bound ({MAX_EMU_ARG_BYTES} bytes)."
                )
            estimated_mapped += max(text_len, 0x100)
    if estimated_mapped > MAX_EMU_TOTAL_MAPPED:
        raise ValueError(
            f"Request needs {estimated_mapped} mapped bytes, which exceeds the emulator mapped-byte budget "
            f"({MAX_EMU_TOTAL_MAPPED})."
        )

    return {
        "arch": arch_info,
        "cc": calling_convention_for(arch_info["arch"], os_hint=os_hint),
        "code_bytes": code_bytes,
        "base_addr": base_ea,
        "end_addr": end_ea,
        "regs": parsed_regs,
        "mem_writes": parsed_writes,
        "args": parsed_args,
        "max_steps": steps_int,
        "timeout_sec": t_float,
    }


def extract_readable_strings(
    memory_dumps: Dict[str, bytes],
    *,
    min_len: int = 4,
    max_strings: int = 100,
) -> List[Dict[str, Any]]:
    """Scan dirty or output buffers for printable ASCII and UTF-16LE strings."""
    floor = max(2, int(min_len))
    cap = max(1, int(max_strings))
    results: List[Dict[str, Any]] = []
    seen = set()

    for base_label, raw_buf in (memory_dumps or {}).items():
        if not isinstance(raw_buf, (bytes, bytearray)) or not raw_buf:
            continue
        buf = bytes(raw_buf)
        base_ea = parse_emu_ea(base_label) or 0

        # ASCII scan
        ascii_used = set()
        start = None
        for idx, b in enumerate(buf):
            if 0x20 <= b <= 0x7E:
                if start is None:
                    start = idx
            else:
                if start is not None and (idx - start) >= floor:
                    text = buf[start:idx].decode("ascii", errors="ignore")
                    addr_hex = hex(base_ea + start)
                    key = (addr_hex, text)
                    ascii_used.update(range(start, idx))
                    if key not in seen:
                        seen.add(key)
                        results.append({"address": addr_hex, "encoding": "ascii", "text": text})
                        if len(results) >= cap:
                            return results
                start = None
        if start is not None and (len(buf) - start) >= floor:
            text = buf[start:].decode("ascii", errors="ignore")
            addr_hex = hex(base_ea + start)
            key = (addr_hex, text)
            ascii_used.update(range(start, len(buf)))
            if key not in seen:
                seen.add(key)
                results.append({"address": addr_hex, "encoding": "ascii", "text": text})
                if len(results) >= cap:
                    return results

        # UTF-16LE scan (both even and odd byte alignments, skipping ASCII run bytes)
        for align in (0, 1):
            u_start = None
            pos = align
            while pos + 1 < len(buf):
                lo, hi = buf[pos], buf[pos + 1]
                if pos not in ascii_used and 0x20 <= lo <= 0x7E and hi == 0:
                    if u_start is None:
                        u_start = pos
                else:
                    if u_start is not None and ((pos - u_start) // 2) >= floor:
                        text = buf[u_start:pos].decode("utf-16-le", errors="ignore")
                        addr_hex = hex(base_ea + u_start)
                        key = (addr_hex, text)
                        if key not in seen:
                            seen.add(key)
                            results.append({"address": addr_hex, "encoding": "utf16le", "text": text})
                            if len(results) >= cap:
                                return results
                    u_start = None
                pos += 2
            if u_start is not None and ((pos - u_start) // 2) >= floor:
                text = buf[u_start:pos].decode("utf-16-le", errors="ignore")
                addr_hex = hex(base_ea + u_start)
                key = (addr_hex, text)
                if key not in seen:
                    seen.add(key)
                    results.append({"address": addr_hex, "encoding": "utf16le", "text": text})
                    if len(results) >= cap:
                        return results

    return results


def summarize_emu_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """Produce a compact overview dict for formatting and Ghidra comment generation."""
    return {
        "arch": result.get("arch"),
        "stop_reason": result.get("stop_reason"),
        "steps": result.get("steps", 0),
        "return_value": result.get("return_value"),
        "decoded_string_count": len(result.get("decoded_strings") or []),
        "dirty_region_count": len(result.get("dirty_regions") or []),
        "indirect_target_count": len(result.get("indirect_targets") or []),
    }
