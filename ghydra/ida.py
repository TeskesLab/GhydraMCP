"""Opt-in local client for Hex-Rays IDA Pro via external ``ida-pro-mcp``.

GhydraMCP does not embed an IDA plugin or reimplement Ghidra REST API 3000 inside
IDA. Instead, this module discovers running ``mrexodia/ida-pro-mcp`` HTTP JSON-RPC
servers (both the IDA GUI plugin and ``idalib-mcp`` headless workers), talks to
their stateless ``POST /mcp`` endpoint, normalizes three-channel tool errors and
50k output truncation metadata, and correlates static addresses against Ghidra via
MD5/path identity and imagebase deltas.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import importlib.util
import ipaddress
import json
import math
import os
import posixpath
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlparse, urlunparse

import requests

from .core import ida_sync as core_ida_sync
from .utils.validators import truthy
from .x64dbg import _never_sent, restore_types

_ORIG_REQUESTS_POST = requests.post
_ORIG_REQUESTS_GET = requests.get
_NO_ENV_THREAD_LOCAL = threading.local()


def _get_no_env_session() -> requests.Session:
    """Return a per-thread ``requests.Session`` with ``trust_env=False`` (no env proxies/.netrc)."""
    sess = getattr(_NO_ENV_THREAD_LOCAL, "session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = False
        _NO_ENV_THREAD_LOCAL.session = sess
    return sess


def _is_unsafe_path_chars(text: str) -> bool:
    return any(ord(c) <= 0x20 or ord(c) == 0x7F for c in text)


def _norm_addr_str(raw: Any) -> str:
    """Convert int/str addresses safely without turning integer ``0x401000`` into decimal hex."""
    if isinstance(raw, bool) or raw is None:
        return ""
    if isinstance(raw, int):
        return hex(raw) if raw >= 0 else ""
    return str(raw).strip()

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 13337
PORT_STEP = 100
MAX_SCAN_PORTS = 10
PROBE_TIMEOUT = 1.5
READ_TIMEOUT = 30.0
DOWNLOAD_TIMEOUT = 30.0
CONNECT_ATTEMPTS = 2
DELIVERED_ATTEMPTS = 2

CONFIG_SECTION = "ida"

EXPORT_META = ".ghydra.json"
DIGEST_RE = re.compile(r"\A[0-9a-f]{12}\Z")
ENV_IDALIB_PYTHON = "GHYDRA_IDA_PYTHON"
EXPORT_ARTIFACTS = ("c", "asm", "index", "readme")
EXPORT_MAX_BYTES = 40000

ENV_ENABLED = "GHYDRA_IDA"
ENV_HOST = "GHYDRA_IDA_HOST"
ENV_PORT = "GHYDRA_IDA_PORT"
ENV_URL = "GHYDRA_IDA_URL"
ENV_ALLOW_REMOTE = "GHYDRA_IDA_ALLOW_REMOTE"
ENV_ALLOW_UNSAFE = "GHYDRA_IDA_ALLOW_UNSAFE"
ENV_INSTANCES_DIR = "GHYDRA_IDA_INSTANCES_DIR"

ERROR_IDA_ERROR = "IDA_ERROR"
ERROR_IDA_DISABLED = "IDA_DISABLED"
ERROR_IDA_MISSING = "IDA_MISSING"
ERROR_IDA_BUSY = "IDA_BUSY"
ERROR_IDA_NO_HEXRAYS = "IDA_NO_HEXRAYS"
ERROR_IDA_IDB_LOCKED = "IDA_IDB_LOCKED"
ERROR_IDA_NOT_SAME_BINARY = "IDA_NOT_SAME_BINARY"
ERROR_IDA_NOT_FOUND = "IDA_NOT_FOUND"
ERROR_IDA_AMBIGUOUS_INSTANCE = "IDA_AMBIGUOUS_INSTANCE"
ERROR_IDA_TRUNCATED = "IDA_TRUNCATED"
ERROR_IDA_UNSAFE_REFUSED = "IDA_UNSAFE_REFUSED"
ERROR_IDA_REMOTE_REFUSED = "IDA_REMOTE_REFUSED"
ERROR_IDA_TIMEOUT = "IDA_TIMEOUT"
ERROR_IDA_UNCERTAIN = "IDA_UNCERTAIN"

ERROR_CODES = (
    ERROR_IDA_ERROR,
    ERROR_IDA_DISABLED,
    ERROR_IDA_MISSING,
    ERROR_IDA_BUSY,
    ERROR_IDA_NO_HEXRAYS,
    ERROR_IDA_IDB_LOCKED,
    ERROR_IDA_NOT_SAME_BINARY,
    ERROR_IDA_NOT_FOUND,
    ERROR_IDA_AMBIGUOUS_INSTANCE,
    ERROR_IDA_TRUNCATED,
    ERROR_IDA_UNSAFE_REFUSED,
    ERROR_IDA_REMOTE_REFUSED,
    ERROR_IDA_TIMEOUT,
    ERROR_IDA_UNCERTAIN,
)

# Read-only ida-pro-mcp tools that may be retried safely on transport reset.
READ_ONLY_TOOLS = frozenset({
    "server_health",
    "survey_binary",
    "lookup_funcs",
    "func_query",
    "list_funcs",
    "list_globals",
    "entity_query",
    "imports",
    "imports_query",
    "find_regex",
    "search_text",
    "decompile",
    "disasm",
    "xrefs_to",
    "xref_query",
    "callees",
    "callers",
    "read_bytes",
    "read_int",
    "read_string",
    "analyze_funcs",
    "basic_blocks",
    "stack_frame",
    "int_convert",
})

# Tools that mutate state and must never be retried automatically even if a server sets readOnlyHint.
_MUTATING_TOOLS = frozenset({
    "rename",
    "set_comments",
    "set_type",
    "declare_type",
    "define_func",
    "define_code",
    "undefine",
    "patch",
    "patch_asm",
    "set_stack_var_type",
    "set_lvar_type",
    "rename_stack_frame_variable",
    "rename_lvar",
    "delete_stack_frame_variable",
    "set_global_type",
    "set_struct_member_type",
    "set_function_prototype",
    "set_bookmark",
    "delete_bookmark",
})

_FATAL_TRANSPORT_CODES = frozenset({
    ERROR_IDA_MISSING,
    ERROR_IDA_REMOTE_REFUSED,
    ERROR_IDA_UNSAFE_REFUSED,
    ERROR_IDA_UNCERTAIN,
})
# Tools gated behind ida-pro-mcp's ?ext=unsafe query extension.
UNSAFE_TOOLS = frozenset({
    "py_eval",
    "py_exec_file",
    "diff_before_after",
    "dbg_regs",
    "dbg_callstack",
    "dbg_list_bps",
    "dbg_start",
    "dbg_exit",
    "dbg_continue",
    "dbg_step_into",
    "dbg_step_over",
    "dbg_run_to",
    "dbg_add_bp",
    "dbg_delete_bp",
    "dbg_enable_bp",
    "dbg_read",
    "dbg_write",
})


class IDAError(Exception):
    """A failure from the IDA integration, carrying a typed contract code."""

    def __init__(self, message: str, code: str = "IDA_ERROR", details: Optional[dict] = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = dict(details or {})


def connectable_host(host: Optional[str]) -> str:
    """Normalize wildcard bind addresses to their local loopback targets."""
    cleaned = str(host or "").strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned or cleaned == "0.0.0.0":
        return "127.0.0.1"
    if cleaned in ("::", "::0"):
        return "::1"
    return cleaned


def is_loopback_host(host: Optional[str]) -> bool:
    """Return True if *host* resolves syntactically to local loopback."""
    raw = str(host or "").strip()
    if not raw:
        return False
    candidate = connectable_host(raw).lower()
    if candidate in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def validate_endpoint_url(url: str, *, allow_remote: bool = False, allow_unsafe: bool = False) -> str:
    """Validate an IDA MCP URL against loopback and ``?ext=unsafe`` guardrails.

    Returns the canonical ``/mcp`` URL string with ``ext=unsafe`` stripped unless
    explicitly enabled.
    """
    raw = str(url or "").strip()
    if not raw:
        raise IDAError("Empty IDA MCP URL.", code="IDA_MISSING")
    if "\\" in raw or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw):
        raise IDAError(
            f"Invalid IDA URL {url!r}: contains disallowed whitespace, control characters, or backslash.",
            code="IDA_ERROR",
        )
    if "://" not in raw:
        raw = f"http://{raw}"

    try:
        parsed = urlparse(raw)
        parsed_port = parsed.port
    except ValueError as exc:
        raise IDAError(
            f"Invalid IDA URL {url!r}: {exc}",
            code="IDA_ERROR",
        ) from exc
    if parsed.scheme not in ("http", "https"):
        raise IDAError(
            f"Unsupported URL scheme {parsed.scheme!r}; expected http or https.",
            code="IDA_ERROR",
        )
    if parsed.username is not None or parsed.password is not None:
        raise IDAError(
            f"Invalid IDA URL {url!r}: URL userinfo credentials are not permitted.",
            code="IDA_ERROR",
        )
    hostname = parsed.hostname or ""
    if not hostname:
        raise IDAError(f"IDA URL {url!r} has no hostname.", code="IDA_ERROR")
    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        raise IDAError(
            f"Invalid port {parsed_port} in IDA URL {url!r}; expected 1-65535.",
            code="IDA_ERROR",
        )
    if not allow_remote and not is_loopback_host(hostname):
        raise IDAError(
            f"Refusing non-loopback IDA host {hostname!r} (enable allow_remote only on trusted links).",
            code="IDA_REMOTE_REFUSED",
        )

    conn_host = connectable_host(hostname)
    authority_host = f"[{conn_host}]" if ":" in conn_host else conn_host
    netloc = f"{authority_host}:{parsed_port}" if parsed_port is not None else authority_host

    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    ext_values = [val for key, val in query_pairs if key.lower() == "ext"]
    has_unsafe_ext = any(
        "unsafe" in [tok.strip().lower() for tok in val.split(",")]
        for val in ext_values
    )
    if has_unsafe_ext and not allow_unsafe:
        raise IDAError(
            "Refusing ?ext=unsafe on IDA MCP URL because allow_unsafe is disabled.",
            code="IDA_UNSAFE_REFUSED",
        )

    path = parsed.path or "/mcp"
    if path == "/":
        path = "/mcp"
    elif not path.endswith("/mcp"):
        path = path.rstrip("/") + "/mcp"

    if allow_unsafe and not has_unsafe_ext:
        existing_tokens = [
            tok.strip()
            for val in ext_values
            for tok in val.split(",")
            if tok.strip()
        ]
        if "unsafe" not in [t.lower() for t in existing_tokens]:
            existing_tokens.append("unsafe")
        filtered = [(k, v) for k, v in query_pairs if k.lower() != "ext"]
        filtered.append(("ext", ",".join(existing_tokens)))
        query = urlencode(filtered)
    else:
        query = parsed.query

    return urlunparse((parsed.scheme, netloc, path, "", query, ""))


def check_idalib_available() -> Dict[str, Any]:
    """Check offline ``idapro`` availability for ``--backend idalib``."""
    py_exe = os.environ.get(ENV_IDALIB_PYTHON, "").strip() or sys.executable
    try:
        same_python = os.path.abspath(py_exe) == os.path.abspath(sys.executable)
    except OSError:
        same_python = False

    if same_python:
        try:
            avail = importlib.util.find_spec("idapro") is not None
        except Exception:  # noqa: BLE001
            avail = False
        return {
            "available": avail,
            "python": py_exe,
            "detail": "idapro installed" if avail else "idapro module not found",
        }

    if not os.path.isfile(py_exe):
        return {
            "available": False,
            "python": py_exe,
            "detail": f"interpreter not found: {py_exe}",
        }
    try:
        proc = subprocess.run(
            [py_exe, "-c", "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('idapro') else 1)"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        avail = proc.returncode == 0
        detail = "idapro installed" if avail else "idapro module not found"
    except (OSError, subprocess.SubprocessError) as exc:
        avail = False
        detail = str(exc)
    return {"available": avail, "python": py_exe, "detail": detail}


def resolve_config(section: Optional[dict] = None) -> Dict[str, Any]:
    """Resolve IDA Pro integration settings (config file wins over environment)."""
    settings = dict(section or {})

    if "enabled" in settings and settings["enabled"] is not None:
        enabled = truthy(settings["enabled"])
        source = "config"
    elif os.environ.get(ENV_ENABLED) is not None:
        enabled = truthy(os.environ.get(ENV_ENABLED))
        source = "env"
    else:
        enabled = False
        source = "default"

    host = (
        str(settings.get("host") or "").strip()
        or str(os.environ.get(ENV_HOST) or "").strip()
        or DEFAULT_HOST
    )
    cfg_raw_port = settings.get("port")
    if isinstance(cfg_raw_port, bool):
        cfg_port = 0
    else:
        try:
            cfg_port = int(cfg_raw_port) if cfg_raw_port not in (None, "") else 0
        except (TypeError, ValueError):
            cfg_port = 0
    env_raw_port = os.environ.get(ENV_PORT)
    try:
        env_port = int(env_raw_port) if env_raw_port else 0
    except (TypeError, ValueError):
        env_port = 0
    port = cfg_port if cfg_port else env_port

    cfg_url = str(settings.get("url") or "").strip()
    has_cfg_port = (
        isinstance(cfg_raw_port, (bool, str))
        and cfg_raw_port != ""
    ) or (cfg_raw_port is not None and cfg_raw_port != "" and cfg_raw_port != 0)
    has_cfg_endpoint = (
        bool(str(settings.get("host") or "").strip())
        or has_cfg_port
        or bool(cfg_url)
    )
    env_url = "" if has_cfg_endpoint else str(os.environ.get(ENV_URL) or "").strip()
    url = cfg_url or env_url

    if "allow_remote" in settings and settings["allow_remote"] is not None:
        allow_remote = truthy(settings["allow_remote"])
    elif os.environ.get(ENV_ALLOW_REMOTE) is not None:
        allow_remote = truthy(os.environ.get(ENV_ALLOW_REMOTE))
    else:
        allow_remote = False

    if "allow_unsafe" in settings and settings["allow_unsafe"] is not None:
        allow_unsafe = truthy(settings["allow_unsafe"])
    elif os.environ.get(ENV_ALLOW_UNSAFE) is not None:
        allow_unsafe = truthy(os.environ.get(ENV_ALLOW_UNSAFE))
    else:
        allow_unsafe = False

    return {
        "enabled": enabled,
        "source": source,
        "host": host,
        "port": port,
        "url": url,
        "allow_remote": allow_remote,
        "allow_unsafe": allow_unsafe,
    }


def raw_port_for_validation(section: Optional[dict] = None) -> Any:
    """The raw port value from the source that wins ``resolve_config`` precedence.

    ``resolve_config`` lets a config-file port that parses to a nonzero integer
    win over ``GHYDRA_IDA_PORT``; this returns the raw value of that same winning
    source so callers can validate it without re-deriving a different ordering.
    When no valid port won, an invalid configured value is still returned (so it
    is reported rather than silently defaulted), preferring the config file over
    the environment, and ``None`` when neither names a port.
    """
    settings = dict(section or {})
    cfg_raw = settings.get("port")
    env_raw = os.environ.get(ENV_PORT)

    def _to_int(raw: Any) -> int:
        if isinstance(raw, bool):
            return 0
        try:
            return int(raw) if raw not in (None, "") else 0
        except (TypeError, ValueError):
            return 0

    if _to_int(cfg_raw):
        return cfg_raw
    if _to_int(env_raw):
        return env_raw.strip() if isinstance(env_raw, str) else env_raw
    has_cfg_raw = (
        isinstance(cfg_raw, (bool, str))
        and cfg_raw != ""
    ) or (cfg_raw is not None and cfg_raw != "" and cfg_raw != 0)
    if has_cfg_raw:
        return cfg_raw
    if env_raw is not None and str(env_raw).strip() != "":
        return env_raw.strip() if isinstance(env_raw, str) else env_raw
    return None


def validate_raw_port(raw_port: Any) -> int:
    """Parse a raw configured port; ``0`` means unset, invalid values raise.

    Boolean ports (``int(True)`` would silently become port 1), unparseable
    values and out-of-range numbers are refused with ``IDA_ERROR`` so an
    invalid configured endpoint can never turn into a discovered instance.
    """
    if isinstance(raw_port, bool):
        raise IDAError(f"Invalid IDA port {raw_port!r}.", code="IDA_ERROR")
    if raw_port in (None, "") or (raw_port == 0 and not isinstance(raw_port, str)):
        return 0
    try:
        port_num = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise IDAError(f"Invalid IDA port {raw_port!r}.", code="IDA_ERROR") from exc
    if not (1 <= port_num <= 65535):
        raise IDAError(f"Invalid IDA port {port_num}; expected 1-65535.", code="IDA_ERROR")
    return port_num


def require_enabled(settings: Dict[str, Any]) -> None:
    """Raise ``IDA_DISABLED`` if the IDA integration has not been opted into."""
    if not settings.get("enabled"):
        raise IDAError(
            "IDA integration is disabled. Set GHYDRA_IDA=1 or "
            '{"ida": {"enabled": true}} in ~/.ghydra/config.json to opt in.',
            code="IDA_DISABLED",
        )


def default_instances_dir() -> Path:
    """Return the platform directory where ``ida-pro-mcp`` writes instance files."""
    override = os.environ.get(ENV_INSTANCES_DIR, "").strip()
    if override:
        return Path(os.path.expanduser(override))
    idausr = os.environ.get("IDAUSR", "")
    if idausr:
        first_usr = next((part.strip() for part in idausr.split(os.pathsep) if part.strip()), "")
        if first_usr:
            return Path(os.path.expanduser(first_usr)) / "mcp" / "instances"
    if os.name == "nt":
        appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(appdata) / "Hex-Rays" / "IDA Pro" / "mcp" / "instances"
    return Path.home() / ".idapro" / "mcp" / "instances"


def _pid_alive(pid: Any) -> bool:
    """Return True if *pid* is currently alive on this OS."""
    if isinstance(pid, bool):
        return False
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_int <= 0:
        return False

    if os.name == "nt":
        try:
            import ctypes

            k32 = ctypes.windll.kernel32
            handle = k32.OpenProcess(0x1000, False, pid_int)
            if handle:
                try:
                    exit_code = ctypes.c_ulong(0)
                    if k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                        return exit_code.value == 259
                finally:
                    k32.CloseHandle(handle)
            err_code = int(k32.GetLastError())
            if err_code == 5:  # ERROR_ACCESS_DENIED -> process exists
                return True
            if err_code == 87:  # ERROR_INVALID_PARAMETER -> does not exist
                return False
        except Exception:
            pass
        try:
            proc = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid_int}", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2,
                check=False,
            )
            return bool(re.search(rf"\b{pid_int}\b", proc.stdout or ""))
        except subprocess.TimeoutExpired:
            return True
        except OSError:
            return True

    try:
        os.kill(pid_int, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    try:
        stat_text = Path(f"/proc/{pid_int}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = stat_text.rfind(")")
        if rparen != -1:
            tail = stat_text[rparen + 1:].lstrip()
            if tail.startswith("Z"):
                return False
    except OSError:
        pass
    return True


def _classify_error_message(message: str) -> str:
    """Map an IDA JSON-RPC or structured error string to a typed ``IDA_*`` code."""
    text = str(message or "").lower()
    if "busy" in text and ("tool" in text or "main" in text or "pump" in text):
        return "IDA_BUSY"
    if "hex-rays" in text or "hexrays" in text or "decompiler is not available" in text or "init_hexrays" in text:
        return "IDA_NO_HEXRAYS"
    if "locked" in text and ("idb" in text or "i64" in text or "database" in text or "lock" in text):
        return "IDA_IDB_LOCKED"
    if "?ext=unsafe" in text or "unsafe extension" in text or "not allowed" in text and "unsafe" in text:
        return "IDA_UNSAFE_REFUSED"
    if (
        "not found" in text
        or "not mapped" in text
        or "not a function" in text
        or "failed to resolve" in text
        or "no function" in text
    ):
        return "IDA_NOT_FOUND"
    return "IDA_ERROR"


def parse_address_int(value: Any, *, base_space: Optional[str] = None) -> int:
    """Parse an integer, ``0x`` hex string, plain hex string, or image-space address into an int."""
    if isinstance(value, bool):
        raise IDAError(f"Invalid address: {value!r}", code="IDA_ERROR")
    if isinstance(value, int):
        if value < 0:
            raise IDAError(f"Invalid negative address: {value!r}", code="IDA_ERROR")
        return value
    text = str(value or "").strip()
    if not text:
        raise IDAError("Address must not be empty.", code="IDA_ERROR")
    space, offset = core_ida_sync.parse_ea_with_space(text)
    if offset is None or offset < 0:
        raise IDAError(f"Invalid address: {value!r}", code="IDA_ERROR")
    if not core_ida_sync.is_image_address_space(space, base_space):
        raise IDAError(
            f"Address {value!r} belongs to non-image address space {space!r}.",
            code="IDA_ERROR",
        )
    return offset


def format_address_hex(address: int) -> str:
    """Format an integer address as lowercase ``0x...``."""
    return hex(int(address))


def _format_spaced_addr(ea: int, base_space: Optional[str]) -> str:
    if base_space and base_space.lower() != "ram":
        return f"{base_space}:{ea:x}"
    return hex(ea)


def ida_to_ghidra_address(
    ida_addr: Any,
    ida_base: Any,
    ghidra_base: Any,
    *,
    ida_base_space: Optional[str] = None,
    ghidra_base_space: Optional[str] = None,
) -> str:
    """Translate an IDA static address to the corresponding Ghidra address."""
    i_sp, i_b_parsed = core_ida_sync.parse_ea_with_space(ida_base)
    g_sp, g_b_parsed = core_ida_sync.parse_ea_with_space(ghidra_base)
    eff_i_space = ida_base_space if ida_base_space is not None else i_sp
    eff_g_space = ghidra_base_space if ghidra_base_space is not None else g_sp
    ea = parse_address_int(ida_addr, base_space=eff_i_space)
    if i_b_parsed is None or not core_ida_sync.is_image_address_space(i_sp, eff_i_space):
        raise IDAError(f"Invalid IDA base address: {ida_base!r}", code="IDA_ERROR")
    if g_b_parsed is None or not core_ida_sync.is_image_address_space(g_sp, eff_g_space):
        raise IDAError(f"Invalid Ghidra base address: {ghidra_base!r}", code="IDA_ERROR")
    rva = ea - i_b_parsed
    if rva < 0 or (g_b_parsed + rva) < 0:
        raise IDAError(
            f"IDA address {ida_addr!r} falls below image base {ida_base!r}.",
            code="IDA_ERROR",
        )
    return _format_spaced_addr(g_b_parsed + rva, eff_g_space)


def ghidra_to_ida_address(
    ghidra_addr: Any,
    ghidra_base: Any,
    ida_base: Any,
    *,
    ghidra_base_space: Optional[str] = None,
    ida_base_space: Optional[str] = None,
) -> str:
    """Translate a Ghidra static address to the corresponding IDA address."""
    g_sp, g_b_parsed = core_ida_sync.parse_ea_with_space(ghidra_base)
    i_sp, i_b_parsed = core_ida_sync.parse_ea_with_space(ida_base)
    eff_g_space = ghidra_base_space if ghidra_base_space is not None else g_sp
    eff_i_space = ida_base_space if ida_base_space is not None else i_sp
    ga = parse_address_int(ghidra_addr, base_space=eff_g_space)
    if g_b_parsed is None or not core_ida_sync.is_image_address_space(g_sp, eff_g_space):
        raise IDAError(f"Invalid Ghidra base address: {ghidra_base!r}", code="IDA_ERROR")
    if i_b_parsed is None or not core_ida_sync.is_image_address_space(i_sp, eff_i_space):
        raise IDAError(f"Invalid IDA base address: {ida_base!r}", code="IDA_ERROR")
    rva = ga - g_b_parsed
    if rva < 0 or (i_b_parsed + rva) < 0:
        raise IDAError(
            f"Ghidra address {ghidra_addr!r} falls below image base {ghidra_base!r}.",
            code="IDA_ERROR",
        )
    return _format_spaced_addr(i_b_parsed + rva, eff_i_space)


def _first_present(mapping: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = mapping.get(key)
        if value not in (None, ""):
            return value
    return None


def correlate_target(
    ghidra_info: Dict[str, Any],
    ida_metadata: Dict[str, Any],
    ida_health: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Verify binary identity between Ghidra and IDA and compute the RVA delta.

    Comparison priority:
    1. MD5 or SHA-256 hash when present on both sides (mismatch refuses with
       ``IDA_NOT_SAME_BINARY`` immediately).
    2. Normalized executable paths via ``ghydra.core.ida_sync.normalize_binary_path``
       when hashes are missing on either side.
    """
    health = dict(ida_health or {})
    meta = dict(ida_metadata or {})
    ghidra = dict(ghidra_info or {})

    ver = core_ida_sync.verify_binary_identity(ghidra, meta, health)
    if not ver.get("ok"):
        raise IDAError(
            str(ver.get("message") or "Binary correlation failed."),
            code=str(ver.get("code") or "IDA_ERROR"),
        )

    ghidra_base = int(ver["ghidra_base"])
    ida_base = int(ver["ida_base"])
    g_space = ver.get("ghidra_base_space")
    i_space = ver.get("ida_base_space")
    return {
        "matched": True,
        "matched_by": str(ver["matched_by"]),
        "ghidra_program": _first_present(ghidra, "name", "programName", "executablePath") or "",
        "ida_module": _first_present(meta, "module") or _first_present(health, "module") or "",
        "ida_idb_path": _first_present(health, "idb_path") or "",
        "md5": _first_present(meta, "md5") or "",
        "sha256": _first_present(meta, "sha256") or "",
        "ghidra_image_base": _format_spaced_addr(ghidra_base, g_space),
        "ida_image_base": _format_spaced_addr(ida_base, i_space),
        "ghidra_base_space": g_space,
        "ida_base_space": i_space,
        "delta": hex(ghidra_base - ida_base),
        "delta_int": ghidra_base - ida_base,
    }


def _extract_structured_error(payload: Any, *, check_result_list: bool = True) -> Optional[str]:
    """Inspect ``structuredContent`` (including FastMCP ``result`` wrappers) for channel-3 business errors."""
    if isinstance(payload, dict):
        err = payload.get("error")
        if err:
            return str(err)
        if "result" in payload:
            inner = payload.get("result")
            if isinstance(inner, dict):
                return _extract_structured_error(inner, check_result_list=check_result_list)
            if check_result_list and isinstance(inner, list):
                return _extract_structured_error(inner, check_result_list=check_result_list)
        return None
    if isinstance(payload, list) and payload:
        errors = []
        has_success = False
        for item in payload:
            if isinstance(item, dict):
                if item.get("error"):
                    errors.append(str(item["error"]))
                else:
                    has_success = True
            else:
                has_success = True
        if errors and not has_success:
            return "; ".join(errors)
    return None


def _extract_text_blocks(content: Any) -> str:
    """Join text blocks from MCP ``result.content``."""
    if not isinstance(content, list):
        return ""
    parts = []
    for item in content:
        if isinstance(item, dict):
            text = item.get("text")
            if text:
                parts.append(str(text))
    return "\n".join(parts)


class Client:
    """Stateless JSON-RPC 2.0 client for an ``ida-pro-mcp`` HTTP server."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        *,
        url: str = "",
        timeout: float = READ_TIMEOUT,
        allow_remote: bool = False,
        allow_unsafe: bool = False,
    ) -> None:
        if isinstance(timeout, bool):
            raise IDAError(f"Invalid IDA timeout {timeout!r}.", code="IDA_ERROR")
        try:
            self.timeout = float(timeout)
        except (TypeError, ValueError) as exc:
            raise IDAError(f"Invalid IDA timeout {timeout!r}.", code="IDA_ERROR") from exc
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            raise IDAError(f"Invalid IDA timeout {timeout!r}; expected finite > 0.", code="IDA_ERROR")
        self.allow_remote = bool(allow_remote)
        self.allow_unsafe = bool(allow_unsafe)

        if url:
            self.endpoint = validate_endpoint_url(
                url,
                allow_remote=self.allow_remote,
                allow_unsafe=self.allow_unsafe,
            )
            parsed = urlparse(self.endpoint)
            self.host = connectable_host(parsed.hostname)
            self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        else:
            if isinstance(port, bool):
                raise IDAError(f"Invalid IDA port {port!r}.", code="IDA_ERROR")
            self.host = connectable_host(host)
            try:
                self.port = int(port if port not in (None, "", 0) else DEFAULT_PORT)
            except (TypeError, ValueError) as exc:
                raise IDAError(f"Invalid IDA port {port!r}.", code="IDA_ERROR") from exc
            if not (1 <= self.port <= 65535):
                raise IDAError(f"Invalid IDA port {self.port}; expected 1-65535.", code="IDA_ERROR")
            try:
                raw = core_ida_sync.format_endpoint_url(self.host, self.port)
            except ValueError as exc:
                raise IDAError(f"Invalid IDA endpoint {host!r}:{port!r}: {exc}", code="IDA_ERROR") from exc
            self.endpoint = validate_endpoint_url(
                raw,
                allow_remote=self.allow_remote,
                allow_unsafe=self.allow_unsafe,
            )

        self._request_id = 0
        self._read_only: Dict[str, bool] = {}
        self._schemas: Dict[str, dict] = {}

    def _is_read_only(self, tool_name: str) -> bool:
        if tool_name in READ_ONLY_TOOLS:
            return True
        if tool_name in UNSAFE_TOOLS or tool_name in _MUTATING_TOOLS:
            return False
        return bool(self._read_only.get(tool_name, False))

    def _post(
        self,
        method: str,
        params: Optional[dict] = None,
        *,
        timeout: Optional[float] = None,
        read_only: bool = True,
    ) -> Any:
        raw_t = self.timeout if timeout is None else timeout
        if isinstance(raw_t, bool):
            raise IDAError(f"Invalid IDA timeout {raw_t!r}.", code="IDA_ERROR")
        try:
            read_t = float(raw_t)
        except (TypeError, ValueError) as exc:
            raise IDAError(f"Invalid IDA timeout {raw_t!r}.", code="IDA_ERROR") from exc
        if not math.isfinite(read_t) or read_t <= 0:
            raise IDAError(f"Invalid IDA timeout {raw_t!r}; expected finite > 0.", code="IDA_ERROR")

        self._request_id += 1
        req_id = self._request_id
        body: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            body["params"] = params

        max_attempts = DELIVERED_ATTEMPTS if read_only else CONNECT_ATTEMPTS
        req_kwargs: Dict[str, Any] = {
            "json": body,
            "headers": {"Content-Type": "application/json", "Accept": "application/json"},
            "timeout": (min(5.0, read_t), read_t),
            "allow_redirects": False,
        }
        try:
            ep_host = urlparse(self.endpoint).hostname
        except ValueError:
            ep_host = ""
        is_loopback = is_loopback_host(ep_host)
        if not self.allow_remote or is_loopback:
            # "all" must be cleared too: requests otherwise merges ALL_PROXY /
            # all_proxy from the environment and sends the RPC body to it.
            req_kwargs["proxies"] = {"http": None, "https": None, "all": None}
        use_no_env = is_loopback and requests.post is _ORIG_REQUESTS_POST

        for attempt in range(max_attempts):
            try:
                if use_no_env:
                    response = _get_no_env_session().post(self.endpoint, **req_kwargs)
                else:
                    response = requests.post(self.endpoint, **req_kwargs)
            except requests.exceptions.Timeout as exc:
                if attempt + 1 < max_attempts and read_only:
                    continue
                raise IDAError(
                    f"IDA MCP request {method!r} timed out after {read_t:.1f}s ({exc}).",
                    code="IDA_TIMEOUT",
                ) from exc
            except requests.exceptions.RequestException as exc:
                if _never_sent(exc):
                    if attempt + 1 < CONNECT_ATTEMPTS:
                        continue
                    raise IDAError(
                        f"No ida-pro-mcp server answered at {self.endpoint} ({exc}).",
                        code="IDA_MISSING",
                    ) from exc
                if read_only and attempt + 1 < max_attempts:
                    continue
                if not read_only:
                    raise IDAError(
                        f"IDA MCP took {method!r} but the connection broke before a reply arrived ({exc}).",
                        code="IDA_UNCERTAIN",
                    ) from exc
                raise IDAError(
                    f"Transport error talking to IDA MCP at {self.endpoint}: {exc}",
                    code="IDA_MISSING",
                ) from exc

            if 300 <= response.status_code < 400:
                raise IDAError(
                    f"Refusing HTTP {response.status_code} redirect from IDA MCP endpoint {self.endpoint}.",
                    code="IDA_REMOTE_REFUSED",
                )
            if response.status_code >= 500:
                raise IDAError(
                    f"IDA MCP HTTP {response.status_code}: {response.text[:240]}",
                    code="IDA_ERROR",
                )
            if response.status_code >= 400:
                code = _classify_error_message(response.text)
                raise IDAError(
                    f"IDA MCP HTTP {response.status_code}: {response.text[:240]}",
                    code=code,
                )

            try:
                payload = response.json()
            except ValueError as exc:
                raise IDAError(
                    f"Invalid JSON from IDA MCP server: {exc}",
                    code="IDA_ERROR",
                ) from exc

            if not isinstance(payload, dict):
                raise IDAError("Unexpected non-object JSON-RPC response from IDA MCP.", code="IDA_ERROR")

            if "id" in payload:
                resp_id = payload.get("id")
                if isinstance(resp_id, bool) or resp_id != req_id:
                    raise IDAError(
                        f"IDA MCP JSON-RPC response id mismatch (expected {req_id!r}, got {resp_id!r}).",
                        code="IDA_ERROR",
                    )

            rpc_error = payload.get("error")
            if isinstance(rpc_error, dict):
                msg = str(rpc_error.get("message") or "IDA MCP JSON-RPC error")
                raise IDAError(msg, code=_classify_error_message(msg))
            if rpc_error:
                msg = str(rpc_error)
                raise IDAError(msg, code=_classify_error_message(msg))

            if "result" not in payload:
                raise IDAError("Malformed JSON-RPC response from IDA MCP (missing 'result').", code="IDA_ERROR")

            return payload.get("result")

        raise IDAError(f"IDA MCP request {method!r} failed.", code="IDA_ERROR")

    def download_output(self, download_url: str) -> Any:
        """Fetch an overflow output blob from ``GET /output/<uuid>.json``."""
        try:
            parsed = urlparse(str(download_url or ""))
            if not parsed.scheme or not parsed.netloc:
                base = urlparse(self.endpoint)
                path = str(download_url or "")
                if not path.startswith("/"):
                    path = "/" + path
                target = urlunparse((base.scheme, base.netloc, path, "", "", ""))
            else:
                target = str(download_url)
            parsed_target = urlparse(target)
        except ValueError as exc:
            raise IDAError(
                f"Invalid IDA overflow download URL {download_url!r}: {exc}",
                code="IDA_TRUNCATED",
            ) from exc

        host = parsed_target.hostname or ""
        if not self.allow_remote and not is_loopback_host(host):
            raise IDAError(
                f"Refusing overflow download from non-loopback host {host!r}.",
                code="IDA_REMOTE_REFUSED",
            )
        base_ep = urlparse(self.endpoint)
        if parsed_target.scheme != base_ep.scheme or parsed_target.netloc != base_ep.netloc:
            raise IDAError(
                f"Unexpected cross-origin IDA overflow download URL: {target!r}.",
                code="IDA_TRUNCATED",
            )
        if parsed_target.query or parsed_target.params or parsed_target.fragment:
            raise IDAError(
                f"Unexpected query or fragment in IDA overflow download URL: {download_url!r}.",
                code="IDA_TRUNCATED",
            )
        raw_path = parsed_target.path or ""
        unquoted_path = raw_path
        has_backslash = "\\" in raw_path
        has_dotdot = ".." in raw_path.split("/")
        for _ in range(3):
            nxt_unq = unquote(unquoted_path)
            if "\\" in nxt_unq:
                has_backslash = True
            if ".." in nxt_unq.split("/"):
                has_dotdot = True
            if nxt_unq == unquoted_path:
                break
            unquoted_path = nxt_unq
        norm_path = posixpath.normpath(unquoted_path)
        if (
            has_backslash
            or has_dotdot
            or "%" in unquoted_path
            or _is_unsafe_path_chars(raw_path)
            or _is_unsafe_path_chars(unquoted_path)
            or not norm_path.startswith("/output/")
        ):
            raise IDAError(
                f"Unexpected IDA overflow download path: {parsed_target.path!r}.",
                code="IDA_TRUNCATED",
            )

        try:
            dl_kwargs: Dict[str, Any] = {"timeout": DOWNLOAD_TIMEOUT, "allow_redirects": False}
            dl_loopback = is_loopback_host(parsed_target.hostname)
            if not self.allow_remote or dl_loopback:
                dl_kwargs["proxies"] = {"http": None, "https": None, "all": None}
            if dl_loopback and requests.get is _ORIG_REQUESTS_GET:
                response = _get_no_env_session().get(target, **dl_kwargs)
            else:
                response = requests.get(target, **dl_kwargs)
            if 300 <= response.status_code < 400:
                raise IDAError(
                    "Refusing redirect on IDA overflow download.",
                    code="IDA_TRUNCATED",
                )
            response.raise_for_status()
            return response.json()
        except IDAError:
            raise
        except (requests.exceptions.RequestException, ValueError) as exc:
            raise IDAError(
                f"Failed to fetch truncated IDA output from {target}: {exc}",
                code="IDA_TRUNCATED",
            ) from exc

    def list_tools(self) -> List[Dict[str, Any]]:
        """Call ``tools/list`` and cache tool schemas and ``readOnlyHint`` metadata."""
        result = self._post("tools/list", {}, read_only=True)
        tools = result.get("tools", []) if isinstance(result, dict) else []
        if not isinstance(tools, list):
            return []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = tool.get("name")
            if not name:
                continue
            annotations = tool.get("annotations") or {}
            if isinstance(annotations, dict) and "readOnlyHint" in annotations:
                self._read_only[name] = (annotations["readOnlyHint"] is True)
            schema = tool.get("inputSchema")
            if isinstance(schema, dict):
                self._schemas[name] = schema
        return tools

    def call_tool(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        fetch_full: bool = False,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Call an ``ida-pro-mcp`` tool and normalize 3-channel errors + truncation."""
        name = str(tool_name or "").strip()
        if not name:
            raise IDAError("Tool name must not be empty.", code="IDA_ERROR")
        if name in UNSAFE_TOOLS and not self.allow_unsafe:
            raise IDAError(
                f"Refusing unsafe IDA tool {name!r}; set allow_unsafe=true (?ext=unsafe) to opt in.",
                code="IDA_UNSAFE_REFUSED",
            )

        if arguments and name not in self._schemas and any(isinstance(v, str) for v in arguments.values()):
            try:
                self.list_tools()
            except IDAError:
                pass
        schema = self._schemas.get(name)
        coerced_args = restore_types(schema, dict(arguments or {})) if schema else dict(arguments or {})
        read_only = self._is_read_only(name)

        result = self._post(
            "tools/call",
            {"name": name, "arguments": coerced_args},
            timeout=timeout,
            read_only=read_only,
        )
        if not isinstance(result, dict):
            return {"tool": name, "data": result, "text": str(result), "truncated": False}

        text_body = _extract_text_blocks(result.get("content"))
        structured = result.get("structuredContent")

        # Channel 2: MCP isError flag.
        if result.get("isError"):
            message = text_body or str(structured or f"IDA tool {name!r} reported an error.")
            raise IDAError(message, code=_classify_error_message(message))

        # Normalize wrapped {"result": ...} from some FastMCP tools vs direct payloads.
        payload: Any = structured
        if payload is None and text_body:
            try:
                payload = json.loads(text_body)
            except ValueError:
                payload = text_body

        # Channel 3: business error inside structured content with isError=False.
        check_list_errors = name not in ("rename", "set_comments", "set_type")
        structured_err = _extract_structured_error(payload, check_result_list=check_list_errors)
        if structured_err:
            raise IDAError(structured_err, code=_classify_error_message(structured_err))

        meta = result.get("_meta") or {}
        ida_meta = meta.get("ida_mcp") if isinstance(meta, dict) else {}
        if not isinstance(ida_meta, dict):
            ida_meta = {}
        truncated = bool(ida_meta.get("output_truncated"))
        download_url = str(ida_meta.get("download_url") or "")

        if truncated and fetch_full and download_url:
            payload = self.download_output(download_url)
            truncated = False
            dl_err = _extract_structured_error(payload, check_result_list=check_list_errors)
            if dl_err:
                raise IDAError(dl_err, code=_classify_error_message(dl_err))

        return {
            "tool": name,
            "data": payload,
            "text": text_body,
            "truncated": truncated,
            "total_chars": ida_meta.get("total_chars"),
            "download_url": download_url or None,
        }

    def read_resource(self, uri: str) -> Any:
        """Read an ``ida://...`` resource via ``resources/read``."""
        result = self._post("resources/read", {"uri": str(uri)}, read_only=True)
        if not isinstance(result, dict):
            return result
        contents = result.get("contents") or []
        if isinstance(contents, list) and contents:
            first = contents[0]
            if isinstance(first, dict) and first.get("text") is not None:
                text = str(first["text"])
                try:
                    return json.loads(text)
                except ValueError:
                    return text
        return result

    def health(self, *, require_idle: bool = False) -> Dict[str, Any]:
        """Call ``server_health`` (non-blocking even while IDA main thread is busy)."""
        envelope = self.call_tool("server_health", {})
        data = envelope.get("data")
        if not isinstance(data, dict):
            raise IDAError("Unexpected server_health payload from IDA MCP.", code="IDA_ERROR")
        if require_idle and data.get("status") == "busy":
            busy_tool = data.get("busy_tool") or "unknown"
            busy_sec = data.get("busy_sec")
            detail = f" ({busy_sec}s)" if busy_sec is not None else ""
            raise IDAError(
                f"IDA main thread is busy running {busy_tool}{detail}.",
                code="IDA_BUSY",
                details=data,
            )
        return data

    def metadata(self) -> Dict[str, Any]:
        """Read ``ida://idb/metadata``."""
        data = self.read_resource("ida://idb/metadata")
        if not isinstance(data, dict):
            raise IDAError("Unexpected metadata payload from ida://idb/metadata.", code="IDA_ERROR")
        if data.get("error"):
            raise IDAError(str(data["error"]), code=_classify_error_message(str(data["error"])))
        return data

    def survey(self, *, detail_level: str = "standard", fetch_full: bool = False) -> Dict[str, Any]:
        """Run ``survey_binary`` for compact initial binary triage."""
        res = self.call_tool(
            "survey_binary",
            {"detail_level": detail_level},
            fetch_full=fetch_full,
        )
        data = res.get("data")
        if isinstance(data, dict) and "metadata" not in data and "statistics" not in data and isinstance(data.get("result"), dict):
            res["data"] = data["result"]
        return res

    def functions(
        self,
        *,
        offset: int = 0,
        count: int = 100,
        filter_pattern: str = "",
        fetch_full: bool = False,
    ) -> Dict[str, Any]:
        """List functions via ``list_funcs`` using ``offset`` / ``count`` / ``filter``."""
        res = self.call_tool(
            "list_funcs",
            {"queries": {"offset": int(offset), "count": int(count), "filter": str(filter_pattern or "")}},
            fetch_full=fetch_full,
        )
        page = core_ida_sync.normalize_page_payload(res.get("data"), item_key="data")
        if page.get("error"):
            err = str(page["error"])
            raise IDAError(err, code=_classify_error_message(err))
        res["data"] = page
        return res

    def decompile(
        self,
        target: str,
        *,
        include_addresses: bool = True,
        max_lines: int = 500,
        offset: int = 0,
        fetch_full: bool = False,
    ) -> Dict[str, Any]:
        """Decompile *target* (address or function name) with Hex-Rays."""
        resolved = self._resolve_target_address(target)
        res = self.call_tool(
            "decompile",
            {
                "addr": resolved,
                "include_addresses": bool(include_addresses),
                "max_lines": int(max_lines),
                "offset": int(offset),
            },
            fetch_full=fetch_full,
        )
        data = res.get("data")
        if isinstance(data, dict) and "code" not in data and isinstance(data.get("result"), dict):
            data = data["result"]
            res["data"] = data
        if isinstance(data, dict) and data.get("code") is None and data.get("error"):
            err = str(data["error"])
            raise IDAError(err, code=_classify_error_message(err))
        return res

    def disasm(
        self,
        target: str,
        *,
        max_instructions: int = 200,
        offset: int = 0,
        fetch_full: bool = False,
    ) -> Dict[str, Any]:
        """Disassemble *target* (address or function name)."""
        resolved = self._resolve_target_address(target)
        res = self.call_tool(
            "disasm",
            {
                "addr": resolved,
                "max_instructions": int(max_instructions),
                "offset": int(offset),
            },
            fetch_full=fetch_full,
        )
        data = res.get("data")
        if isinstance(data, dict) and "lines" not in data and "asm" not in data and isinstance(data.get("result"), dict):
            res["data"] = data["result"]
        return res

    def xrefs(
        self,
        target: str,
        *,
        direction: str = "both",
        xref_type: str = "any",
        limit: int = 100,
        offset: int = 0,
        fetch_full: bool = False,
    ) -> Dict[str, Any]:
        """Query cross-references to/from *target* (address or name)."""
        res = self.call_tool(
            "xref_query",
            {
                "queries": {
                    "addr": str(target),
                    "direction": str(direction or "both"),
                    "xref_type": str(xref_type or "any"),
                    "count": int(limit),
                    "offset": int(offset),
                }
            },
            fetch_full=fetch_full,
        )
        page = core_ida_sync.normalize_page_payload(res.get("data"), item_key="xrefs")
        if page.get("error"):
            err = str(page["error"])
            raise IDAError(err, code=_classify_error_message(err))
        res["data"] = page
        return res

    def strings(
        self,
        *,
        pattern: str = ".*",
        limit: int = 100,
        offset: int = 0,
        fetch_full: bool = False,
    ) -> Dict[str, Any]:
        """Search IDB strings by case-insensitive regex via ``find_regex``."""
        return self.call_tool(
            "find_regex",
            {
                "pattern": str(pattern or ".*"),
                "limit": int(limit),
                "offset": int(offset),
            },
            fetch_full=fetch_full,
        )

    def rename_functions(
        self,
        items: List[Dict[str, Any]],
        *,
        dry_run: bool = False,
        allow_overwrite: bool = False,
        fetch_full: bool = True,
    ) -> Dict[str, Any]:
        """Batch-rename functions in IDA via ``rename({"batch": {"func": ...}})``."""
        return self.call_tool(
            "rename",
            {
                "batch": {
                    "func": list(items),
                    "dry_run": bool(dry_run),
                    "allow_overwrite": bool(allow_overwrite),
                }
            },
            fetch_full=fetch_full,
        )

    def set_comments(self, items: List[Dict[str, str]], *, fetch_full: bool = True) -> Dict[str, Any]:
        """Set disassembly and decompiler comments via ``set_comments``."""
        return self.call_tool("set_comments", {"items": list(items)}, fetch_full=fetch_full)

    def set_types(self, edits: List[Dict[str, Any]], *, fetch_full: bool = True) -> Dict[str, Any]:
        """Apply function/global/local C type prototypes via ``set_type``."""
        return self.call_tool("set_type", {"edits": list(edits)}, fetch_full=fetch_full)

    def export_funcs(
        self,
        addrs: Sequence[str],
        *,
        fmt: str = "json",
        fetch_full: bool = True,
    ) -> Dict[str, Any]:
        """Export function prototypes, headers, or full bundles via ``export_funcs``."""
        return self.call_tool(
            "export_funcs",
            {"addrs": [str(a) for a in addrs], "format": str(fmt)},
            fetch_full=fetch_full,
            timeout=max(self.timeout, 120.0),
        )

    def _resolve_target_address(self, target: str) -> str:
        """Resolve a symbol name to its IDA address when needed."""
        text = str(target or "").strip()
        if not text:
            raise IDAError("Target function or address is required.", code="IDA_ERROR")
        lowered = text.lower()
        if lowered.startswith("0x"):
            return hex(parse_address_int(text))
        if ":" in text and "::" not in text:
            try:
                return hex(parse_address_int(text))
            except IDAError:
                pass
        bare_hex = any(c.isdigit() for c in text) and bool(re.fullmatch(r"[0-9a-fA-F]+", text))

        def _fallback_bare_hex() -> Optional[str]:
            if not bare_hex:
                return None
            try:
                return hex(parse_address_int(text))
            except IDAError:
                return None

        try:
            res = self.call_tool("lookup_funcs", {"queries": text})
        except IDAError as exc:
            if exc.code == "IDA_NOT_FOUND":
                fb = _fallback_bare_hex()
                if fb is not None:
                    return fb
            raise
        data = res.get("data")
        items = data.get("result") if isinstance(data, dict) and isinstance(data.get("result"), list) else data
        if isinstance(items, list) and items and isinstance(items[0], dict):
            entry = items[0]
            if entry.get("error"):
                err_msg = str(entry["error"])
                err_code = _classify_error_message(err_msg)
                if err_code == "IDA_NOT_FOUND":
                    fb = _fallback_bare_hex()
                    if fb is not None:
                        return fb
                raise IDAError(err_msg, code=err_code)
            fn = entry.get("fn")
            if isinstance(fn, dict) and fn.get("addr"):
                return str(fn["addr"])
        fb = _fallback_bare_hex()
        if fb is not None:
            return fb
        raise IDAError(f"Function or address {target!r} not found in IDA.", code="IDA_NOT_FOUND")


def _unwrap_list_result(envelope: Any) -> List[Dict[str, Any]]:
    """Extract list payloads from Ghidra REST or FastMCP ``result`` wrappers."""
    if isinstance(envelope, list):
        return [item for item in envelope if isinstance(item, dict)]
    if isinstance(envelope, dict):
        result = envelope.get("result")
        if isinstance(result, list):
            return [item for item in result if isinstance(item, dict)]
        data = envelope.get("data")
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
    return []


def _hydrate_ida_signatures(ida_client: Client, ida_funcs: List[Dict[str, Any]]) -> None:
    """Populate missing ``prototype`` fields in *ida_funcs* via ``export_funcs``."""
    need_addrs: List[str] = []
    name_counts: Dict[str, int] = {}
    for fn in ida_funcs:
        if not isinstance(fn, dict):
            continue
        name_val = str(fn.get("name") or "")
        if name_val:
            name_counts[name_val] = name_counts.get(name_val, 0) + 1
        if fn.get("signature") or fn.get("prototype") or fn.get("type"):
            continue
        raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
        addr_norm = _norm_addr_str(raw_addr)
        if addr_norm:
            need_addrs.append(addr_norm)

    by_name: Dict[str, str] = {}
    by_addr: Dict[str, str] = {}
    resolved_addrs: set[str] = set()
    resolved_names: set[str] = set()
    failed_addrs: set[str] = set()
    failed_names: set[str] = set()
    for idx in range(0, len(need_addrs), 100):
        chunk = need_addrs[idx:idx + 100]
        try:
            res = ida_client.export_funcs(chunk, fmt="prototypes", fetch_full=True)
        except IDAError as exc:
            if exc.code in _FATAL_TRANSPORT_CODES:
                raise
            failed_addrs.update(str(a).lower() for a in chunk)
            for a in chunk:
                ea = core_ida_sync.parse_ea(a)
                if ea is not None:
                    failed_addrs.add(hex(ea))
            continue
        raw_data = res.get("data") if isinstance(res, dict) else None
        if isinstance(raw_data, dict) and "functions" not in raw_data and isinstance(raw_data.get("result"), dict):
            raw_data = raw_data["result"]
        if (
            not isinstance(res, dict)
            or not isinstance(raw_data, dict)
            or res.get("truncated")
            or raw_data.get("truncated")
            or raw_data.get("error")
            or core_ida_sync.cursor_incomplete(raw_data, 0)
            or core_ida_sync.next_disasm_offset(raw_data, 0) is not None
            or not isinstance(raw_data.get("functions"), list)
        ):
            failed_addrs.update(str(a).lower() for a in chunk)
            for a in chunk:
                ea = core_ida_sync.parse_ea(a)
                if ea is not None:
                    failed_addrs.add(hex(ea))
            continue
        data = raw_data
        for entry in (data.get("functions") or []):
            if not isinstance(entry, dict):
                continue
            if entry.get("error") or entry.get("truncated"):
                e_addr = _norm_addr_str(entry.get("addr") if entry.get("addr") is not None else entry.get("address"))
                if e_addr:
                    failed_addrs.add(e_addr.lower())
                    ea = core_ida_sync.parse_ea(e_addr)
                    if ea is not None:
                        failed_addrs.add(hex(ea))
                if entry.get("name"):
                    failed_names.add(str(entry["name"]))
                continue
            has_proto_key = any(k in entry for k in ("prototype", "signature", "type"))
            proto = str(entry.get("prototype") or entry.get("signature") or entry.get("type") or "").strip()
            e_addr_raw = entry.get("addr") if entry.get("addr") is not None else entry.get("address")
            e_addr_str = _norm_addr_str(e_addr_raw)
            e_name_str = str(entry.get("name") or "")
            if has_proto_key:
                if e_addr_str:
                    resolved_addrs.add(e_addr_str.lower())
                    ea = core_ida_sync.parse_ea(e_addr_str)
                    if ea is not None:
                        resolved_addrs.add(hex(ea))
                elif e_name_str and name_counts.get(e_name_str) == 1:
                    resolved_names.add(e_name_str)
            if not proto:
                continue
            if e_addr_str:
                by_addr[e_addr_str.lower()] = proto
                ea = core_ida_sync.parse_ea(e_addr_str)
                if ea is not None:
                    by_addr[hex(ea)] = proto
            if e_name_str and name_counts.get(e_name_str) == 1 and not e_addr_str:
                by_name[e_name_str] = proto
    for fn in ida_funcs:
        if not isinstance(fn, dict) or (fn.get("signature") or fn.get("prototype") or fn.get("type")):
            continue
        raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
        addr_key = _norm_addr_str(raw_addr).lower()
        name_key = str(fn.get("name") or "")
        addr_ea = core_ida_sync.parse_ea(addr_key) if addr_key else None
        unique_name = bool(name_key) and name_counts.get(name_key) == 1
        if addr_key in failed_addrs or (addr_ea is not None and hex(addr_ea) in failed_addrs) or (unique_name and name_key in failed_names):
            fn["_signature_unknown"] = True
            continue
        proto = (
            (by_addr.get(addr_key) if addr_key else None)
            or (by_addr.get(hex(addr_ea)) if addr_ea is not None else None)
            or (by_name.get(name_key) if unique_name else None)
        )
        if proto:
            fn["prototype"] = proto
            continue
        confirmed_blank = (
            (addr_key and addr_key in resolved_addrs)
            or (addr_ea is not None and hex(addr_ea) in resolved_addrs)
            or (unique_name and name_key in resolved_names)
        )
        if confirmed_blank:
            fn["prototype"] = ""
        else:
            fn["_signature_unknown"] = True


def _hydrate_ghidra_annotations(
    ghidra_client: Any,
    pairs: List[Dict[str, Any]],
    *,
    include_comments: bool,
    include_signatures: bool,
) -> None:
    """Populate missing Ghidra ``comment`` / ``signature`` fields on matched functions."""
    if not (include_comments or include_signatures):
        return
    for pair in pairs:
        g_fn = pair.get("ghidra")
        if not isinstance(g_fn, dict):
            continue
        need_cmt = include_comments and g_fn.get("comment") is None and g_fn.get("plateComment") is None
        need_sig = include_signatures and g_fn.get("signature") is None
        if not (need_cmt or need_sig):
            continue

        def _mark_unknown(fn: Dict[str, Any] = g_fn, cmt: bool = need_cmt, sig: bool = need_sig) -> None:
            if cmt:
                fn["_comment_unknown"] = True
            if sig:
                fn["_signature_unknown"] = True

        fn_path = f"functions/{quote(str(pair['ghidra_addr']), safe='')}"
        try:
            resp = ghidra_client.get(fn_path, params={})
        except TypeError:
            try:
                resp = ghidra_client.get(fn_path)
            except Exception:
                _mark_unknown()
                continue
        except Exception:
            _mark_unknown()
            continue
        if not isinstance(resp, dict) or resp.get("success") is False or resp.get("error"):
            _mark_unknown()
            continue
        detail = resp.get("result") if isinstance(resp.get("result"), dict) else (resp if "result" not in resp else None)
        if not isinstance(detail, dict) or detail.get("error"):
            _mark_unknown()
            continue
        if need_cmt:
            if "comment" not in detail and "plateComment" not in detail:
                g_fn["_comment_unknown"] = True
            else:
                cmt_text = str(detail.get("comment") or "").strip() or str(detail.get("plateComment") or "").strip()
                g_fn["comment"] = cmt_text
        if need_sig:
            if "signature" not in detail:
                g_fn["_signature_unknown"] = True
            else:
                g_fn["signature"] = str(detail.get("signature") or "").strip()


def _hydrate_ida_comments(ida_client: Client, pairs: List[Dict[str, Any]]) -> None:
    """Populate missing ``comment`` fields on matched IDA functions via ``disasm``."""
    for pair in pairs:
        i_fn = pair.get("ida")
        if not isinstance(i_fn, dict) or i_fn.get("comment") is not None:
            continue
        target = str(pair.get("ida_addr") or i_fn.get("addr") or "")
        if not target:
            continue
        try:
            res = ida_client.disasm(target, max_instructions=1, offset=0)
        except IDAError as exc:
            if exc.code in _FATAL_TRANSPORT_CODES:
                raise
            i_fn["_comment_unknown"] = True
            continue
        except OSError:
            i_fn["_comment_unknown"] = True
            continue
        if (
            not isinstance(res, dict)
            or res.get("truncated")
            or core_ida_sync.disasm_comment_hydration_incomplete(res.get("data"))
        ):
            i_fn["_comment_unknown"] = True
            continue
        cmt = core_ida_sync.extract_disasm_entry_comment(res.get("data"))
        if cmt:
            i_fn["comment"] = cmt


def _collect_ghidra_functions(
    ghidra_client: Any,
    max_functions: int,
) -> Tuple[List[Dict[str, Any]], Optional[int], bool]:
    """Page Ghidra ``GET /functions`` (1000-per-page Java cap) up to *max_functions*."""
    limit = int(max_functions)
    collected: List[Dict[str, Any]] = []
    seen_keys: set[Tuple[str, str]] = set()
    total_reported: Optional[int] = None
    offset = 0
    has_more = False
    max_pages = max(20, (limit // 100) + 5)

    for page_idx in range(max_pages):
        remaining = limit - len(collected)
        if remaining <= 0:
            break
        page_limit = min(remaining, 1000)
        params: Dict[str, Any] = {"limit": page_limit} if page_idx == 0 else {"offset": offset, "limit": page_limit}
        resp = ghidra_client.get("functions", params=params)
        if not isinstance(resp, dict) or resp.get("success") is False or resp.get("error"):
            err = (resp.get("error") or resp.get("message")) if isinstance(resp, dict) else resp
            raise IDAError(
                f"Ghidra /functions failed: {err or 'unknown error'}",
                code="IDA_ERROR",
            )
        meta = resp.get("meta") if isinstance(resp.get("meta"), dict) else {}
        raw_total = meta.get("total") if "total" in meta else resp.get("total")
        if total_reported is None and isinstance(raw_total, int) and not isinstance(raw_total, bool):
            total_reported = int(raw_total)
        links = resp.get("_links") if isinstance(resp.get("_links"), dict) else {}
        has_next_link = bool(links.get("next"))

        page_items = _unwrap_list_result(resp)
        added = 0
        for item in page_items:
            key = (str(item.get("address") or "").strip().lower(), str(item.get("name") or "").strip())
            if key in seen_keys:
                continue
            seen_keys.add(key)
            collected.append(item)
            added += 1
            if len(collected) >= limit:
                break

        if len(collected) >= limit:
            has_more = (
                has_next_link
                or (total_reported is not None and len(collected) < total_reported)
                or (total_reported is None and page_limit > 0 and len(page_items) >= page_limit)
            )
            break
        if not page_items or added == 0:
            has_more = total_reported is not None and len(collected) < total_reported
            break
        offset += len(page_items)
        if total_reported is not None and offset >= total_reported and not has_next_link:
            has_more = False
            break
        if not has_next_link and (total_reported is None or offset >= total_reported) and len(page_items) < page_limit:
            has_more = False
            break
    else:
        has_more = True

    return collected[:limit], total_reported, bool(has_more)


def _collect_ida_sync_functions(
    ida_client: Client,
    max_functions: int,
) -> Tuple[List[Dict[str, Any]], Optional[int], bool]:
    """Page IDA ``list_funcs`` up to *max_functions*, failing closed on errors/truncation."""
    limit = int(max_functions)
    collected: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()
    total_reported: Optional[int] = None
    offset = 0
    has_more = False
    max_pages = max(20, (limit // 50) + 5)

    for _page in range(max_pages):
        remaining = limit - len(collected)
        if remaining <= 0:
            break
        page_count = min(remaining, 1000)
        ida_funcs_resp = ida_client.functions(offset=offset, count=page_count, fetch_full=True)
        ida_page = core_ida_sync.normalize_page_payload(ida_funcs_resp.get("data"), item_key="data")
        if ida_page.get("error"):
            err = str(ida_page["error"])
            raise IDAError(err, code=_classify_error_message(err))
        if ida_funcs_resp.get("truncated") or ida_page.get("truncated"):
            raise IDAError(
                "IDA function listing was truncated and could not be fetched in full.",
                code="IDA_TRUNCATED",
            )
        ida_cursor = ida_page.get("cursor")
        cursor_done = isinstance(ida_cursor, dict) and ida_cursor.get("done") is True
        nxt = core_ida_sync.next_disasm_offset(ida_page, offset)
        if (
            (isinstance(ida_cursor, dict) and ida_cursor.get("cancelled") is True)
            or (nxt is None and core_ida_sync.cursor_incomplete(ida_page, offset))
        ):
            raise IDAError(
                "IDA function listing returned an incomplete or cancelled cursor.",
                code="IDA_TRUNCATED",
            )
        raw_total = ida_page.get("total")
        if total_reported is None and isinstance(raw_total, int) and not isinstance(raw_total, bool):
            total_reported = int(raw_total)
        page_items = _unwrap_list_result(ida_page)
        added = 0
        for item in page_items:
            raw_addr = item.get("addr") if item.get("addr") is not None else item.get("address")
            key = _norm_addr_str(raw_addr).lower() or str(item.get("name") or "")
            if key and key in seen_keys:
                continue
            if key:
                seen_keys.add(key)
            collected.append(item)
            added += 1
            if len(collected) >= limit:
                break

        if len(collected) >= limit:
            has_more = (nxt is not None) or (total_reported is not None and len(collected) < total_reported)
            break
        if nxt is not None:
            if not page_items or added == 0:
                raise IDAError(
                    "IDA list_funcs returned an empty or duplicate page before reaching the next offset.",
                    code="IDA_TRUNCATED",
                )
            offset = nxt
            continue
        if (
            not cursor_done
            and total_reported is not None
            and offset + len(page_items) < total_reported
            and page_items
            and added > 0
        ):
            offset += len(page_items)
            continue
        has_more = total_reported is not None and len(collected) < total_reported
        break
    else:
        has_more = True

    return collected[:limit], total_reported, bool(has_more)


def sync_annotations(
    ghidra_client: Any,
    ida_client: Client,
    *,
    direction: str = "ghidra-to-ida",
    apply: bool = False,
    include_comments: bool = True,
    include_signatures: bool = False,
    overwrite_named: bool = False,
    max_functions: int = 1000,
) -> Dict[str, Any]:
    """Compute and optionally apply RVA-aligned function names, comments, and signatures."""
    if direction not in core_ida_sync.SYNC_DIRECTIONS:
        raise IDAError(
            f"Unsupported sync direction {direction!r}; expected one of {core_ida_sync.SYNC_DIRECTIONS}.",
            code="IDA_ERROR",
        )
    if isinstance(max_functions, bool):
        raise IDAError(f"Invalid max_functions {max_functions!r}; expected positive integer.", code="IDA_ERROR")
    try:
        max_fns = int(max_functions)
    except (TypeError, ValueError) as exc:
        raise IDAError(f"Invalid max_functions {max_functions!r}; expected positive integer.", code="IDA_ERROR") from exc
    if max_fns <= 0:
        raise IDAError(f"Invalid max_functions {max_fns}; expected > 0.", code="IDA_ERROR")

    program_resp = ghidra_client.get("program", params={})
    if not isinstance(program_resp, dict) or program_resp.get("success") is False or program_resp.get("error"):
        err = (program_resp.get("error") or program_resp.get("message")) if isinstance(program_resp, dict) else program_resp
        raise IDAError(f"Ghidra /program failed: {err or 'unknown error'}", code="IDA_ERROR")
    ghidra_info = program_resp.get("result") if isinstance(program_resp.get("result"), dict) else program_resp

    health = ida_client.health(require_idle=False)
    metadata = ida_client.metadata()
    corr = correlate_target(ghidra_info, metadata, health)

    ghidra_funcs, ghidra_total, ghidra_truncated = _collect_ghidra_functions(ghidra_client, max_fns)
    ida_funcs, ida_total, ida_truncated = _collect_ida_sync_functions(ida_client, max_fns)

    pairs = core_ida_sync.matched_pairs(
        ghidra_funcs, ida_funcs, corr["ghidra_image_base"], corr["ida_image_base"]
    )
    if pairs:
        _hydrate_ghidra_annotations(
            ghidra_client,
            pairs,
            include_comments=include_comments,
            include_signatures=include_signatures,
        )
        matched_ida = [p["ida"] for p in pairs]
        if include_signatures:
            _hydrate_ida_signatures(ida_client, matched_ida)
        if include_comments:
            _hydrate_ida_comments(ida_client, pairs)

    plan = core_ida_sync.plan_sync(
        direction,
        ghidra_funcs,
        ida_funcs,
        corr["ghidra_image_base"],
        corr["ida_image_base"],
        include_comments=include_comments,
        include_signatures=include_signatures,
        overwrite_named=overwrite_named,
    )

    out: Dict[str, Any] = dict(plan)
    out["correlation"] = corr
    out_summary = dict(out.get("summary") or {})
    out_summary["ghidra_fetched"] = len(ghidra_funcs)
    out_summary["ida_fetched"] = len(ida_funcs)
    if ghidra_total is not None:
        out_summary["ghidra_total"] = ghidra_total
    if ida_total is not None:
        out_summary["ida_total"] = ida_total
    if ghidra_truncated:
        out_summary["ghidra_truncated"] = True
    if ida_truncated:
        out_summary["ida_truncated"] = True
    out["summary"] = out_summary
    if ghidra_truncated or ida_truncated:
        out["truncated"] = True
    if not apply:
        out["applied"] = False
        out["dry_run"] = True
        out["results"] = {
            "renames": [],
            "comments": [],
            "signatures": [],
            "applied_renames": 0,
            "applied_comments": 0,
            "applied_signatures": 0,
            "failed": 0,
        }
        return out

    rename_outcomes: List[Dict[str, Any]] = []
    comment_outcomes: List[Dict[str, Any]] = []
    signature_outcomes: List[Dict[str, Any]] = []
    applied_renames = 0
    applied_comments = 0
    applied_signatures = 0
    failed = 0
    mutation_truncated = False

    if direction == "ghidra-to-ida":
        chunk_size = 100
        if plan["renames"]:
            for idx in range(0, len(plan["renames"]), chunk_size):
                ops_chunk = plan["renames"][idx:idx + chunk_size]
                batch = [{"addr": op["target_addr"], "name": op["new_name"]} for op in ops_chunk]
                try:
                    res = ida_client.rename_functions(
                        batch,
                        dry_run=False,
                        allow_overwrite=overwrite_named,
                        fetch_full=True,
                    )
                except IDAError as exc:
                    for op in ops_chunk:
                        rename_outcomes.append({"addr": op["target_addr"], "name": op["new_name"], "ok": False, "error": str(exc)})
                    failed += len(batch)
                    continue
                inner_data = res.get("data")
                nested_res_trunc = (
                    isinstance(inner_data, dict)
                    and isinstance(inner_data.get("result"), dict)
                    and bool(inner_data["result"].get("truncated"))
                )
                trunc = bool(res.get("truncated")) or (isinstance(inner_data, dict) and bool(inner_data.get("truncated"))) or nested_res_trunc
                mutation_truncated = mutation_truncated or trunc
                r_out, r_ok, r_fail = core_ida_sync.tally_ida_mutations("rename", inner_data, len(batch), truncated=trunc)
                rename_outcomes.extend(r_out)
                applied_renames += r_ok
                failed += r_fail
        if plan["comments"]:
            for idx in range(0, len(plan["comments"]), chunk_size):
                ops_chunk = plan["comments"][idx:idx + chunk_size]
                batch = [{"addr": op["target_addr"], "comment": op["comment"]} for op in ops_chunk]
                try:
                    res = ida_client.set_comments(batch, fetch_full=True)
                except IDAError as exc:
                    for op in ops_chunk:
                        comment_outcomes.append({"addr": op["target_addr"], "ok": False, "error": str(exc)})
                    failed += len(batch)
                    continue
                inner_data = res.get("data")
                nested_res_trunc = (
                    isinstance(inner_data, dict)
                    and isinstance(inner_data.get("result"), dict)
                    and bool(inner_data["result"].get("truncated"))
                )
                trunc = bool(res.get("truncated")) or (isinstance(inner_data, dict) and bool(inner_data.get("truncated"))) or nested_res_trunc
                mutation_truncated = mutation_truncated or trunc
                c_out, c_ok, c_fail = core_ida_sync.tally_ida_mutations("comment", inner_data, len(batch), truncated=trunc)
                comment_outcomes.extend(c_out)
                applied_comments += c_ok
                failed += c_fail
        if plan.get("signatures"):
            for idx in range(0, len(plan["signatures"]), chunk_size):
                ops_chunk = plan["signatures"][idx:idx + chunk_size]
                edits = [{"kind": "function", "addr": op["target_addr"], "signature": op["signature"]} for op in ops_chunk]
                try:
                    res = ida_client.set_types(edits, fetch_full=True)
                except IDAError as exc:
                    for op in ops_chunk:
                        signature_outcomes.append({"addr": op["target_addr"], "ok": False, "error": str(exc)})
                    failed += len(edits)
                    continue
                inner_data = res.get("data")
                nested_res_trunc = (
                    isinstance(inner_data, dict)
                    and isinstance(inner_data.get("result"), dict)
                    and bool(inner_data["result"].get("truncated"))
                )
                trunc = bool(res.get("truncated")) or (isinstance(inner_data, dict) and bool(inner_data.get("truncated"))) or nested_res_trunc
                mutation_truncated = mutation_truncated or trunc
                s_out, s_ok, s_fail = core_ida_sync.tally_ida_mutations("signature", inner_data, len(edits), truncated=trunc)
                signature_outcomes.extend(s_out)
                applied_signatures += s_ok
                failed += s_fail
    else:
        from .client.exceptions import GhidraError

        for op in plan["renames"]:
            fn_path = f"functions/{quote(str(op['target_addr']), safe='')}"
            try:
                resp = ghidra_client.patch(fn_path, {"name": op["new_name"]})
                ok = isinstance(resp, dict) and resp.get("success", True) is not False and not resp.get("error")
                out_item: Dict[str, Any] = {"addr": op["target_addr"], "name": op["new_name"], "ok": ok}
                if ok:
                    applied_renames += 1
                else:
                    err_msg = (resp.get("error") or resp.get("message")) if isinstance(resp, dict) else None
                    out_item["error"] = str(err_msg or "rejected")
                    failed += 1
                rename_outcomes.append(out_item)
            except GhidraError as exc:
                rename_outcomes.append({"addr": op["target_addr"], "name": op["new_name"], "ok": False, "error": str(exc)})
                failed += 1
        for op in plan["comments"]:
            fn_path = f"functions/{quote(str(op['target_addr']), safe='')}"
            try:
                resp = ghidra_client.patch(fn_path, {"comment": op["comment"]})
                ok = isinstance(resp, dict) and resp.get("success", True) is not False and not resp.get("error")
                out_item = {"addr": op["target_addr"], "ok": ok}
                if ok:
                    applied_comments += 1
                else:
                    err_msg = (resp.get("error") or resp.get("message")) if isinstance(resp, dict) else None
                    out_item["error"] = str(err_msg or "rejected")
                    failed += 1
                comment_outcomes.append(out_item)
            except GhidraError as exc:
                comment_outcomes.append({"addr": op["target_addr"], "ok": False, "error": str(exc)})
                failed += 1
        for op in plan.get("signatures") or []:
            fn_path = f"functions/{quote(str(op['target_addr']), safe='')}"
            try:
                resp = ghidra_client.patch(fn_path, {"signature": op["signature"]})
                ok = isinstance(resp, dict) and resp.get("success", True) is not False and not resp.get("error")
                out_item = {"addr": op["target_addr"], "signature": op["signature"], "ok": ok}
                if ok:
                    applied_signatures += 1
                else:
                    err_msg = (resp.get("error") or resp.get("message")) if isinstance(resp, dict) else None
                    out_item["error"] = str(err_msg or "rejected")
                    failed += 1
                signature_outcomes.append(out_item)
            except GhidraError as exc:
                signature_outcomes.append({"addr": op["target_addr"], "ok": False, "error": str(exc)})
                failed += 1

    out["applied"] = True
    out["dry_run"] = False
    out["results"] = {
        "renames": rename_outcomes,
        "comments": comment_outcomes,
        "signatures": signature_outcomes,
        "applied_renames": applied_renames,
        "applied_comments": applied_comments,
        "applied_signatures": applied_signatures,
        "failed": failed,
    }
    if mutation_truncated:
        out["results"]["truncated"] = True
    return out


def discover_instances(
    instances_dir: Optional[Path] = None,
    *,
    check_pid: bool = True,
    probe: bool = True,
    allow_remote: bool = False,
    timeout: float = PROBE_TIMEOUT,
) -> List[Dict[str, Any]]:
    """Discover registered ``ida-pro-mcp`` GUI and ``idalib`` worker instances."""
    root = Path(instances_dir) if instances_dir is not None else default_instances_dir()
    if not root.is_dir():
        return []

    found: List[Dict[str, Any]] = []
    for path in sorted(root.glob("instance_*.json")):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError):
            continue
        if not isinstance(raw, dict):
            continue

        pid = raw.get("pid")
        if check_pid and pid is not None and not _pid_alive(pid):
            continue

        raw_host = raw.get("host")
        if not raw_host or not str(raw_host).strip():
            continue
        host = connectable_host(raw_host)
        raw_port = raw.get("port")
        if isinstance(raw_port, bool):
            continue
        try:
            port = int(raw_port or 0)
        except (TypeError, ValueError):
            continue
        if not (1 <= port <= 65535):
            continue
        if not allow_remote and not is_loopback_host(host):
            continue

        record: Dict[str, Any] = {
            "host": host,
            "port": port,
            "pid": pid,
            "binary": raw.get("binary") or "",
            "idb_path": raw.get("idb_path") or "",
            "started_at": raw.get("started_at"),
            "backend": raw.get("backend") or "gui",
            "instance_file": str(path),
            "reachable": False,
            "health": None,
            "metadata": None,
        }

        if probe:
            try:
                client = Client(host=host, port=port, timeout=timeout, allow_remote=allow_remote)
                health = client.health(require_idle=False)
                record["reachable"] = True
                record["health"] = health
                if health.get("status") != "busy":
                    try:
                        record["metadata"] = client.metadata()
                    except IDAError:
                        record["metadata"] = None
            except IDAError:
                record["reachable"] = False

        found.append(record)

    return found


def select_instance(
    instances: List[Dict[str, Any]],
    *,
    md5: str = "",
    binary_path: str = "",
) -> Dict[str, Any]:
    """Select an unambiguous IDA instance, or raise ``IDA_AMBIGUOUS_INSTANCE``."""
    live = [inst for inst in instances if inst.get("reachable", True)]
    if not live:
        raise IDAError(
            "No running ida-pro-mcp instances found. Start IDA with ida-pro-mcp or pass --ida-port / --ida-url.",
            code="IDA_MISSING",
        )

    want_md5 = core_ida_sync.is_valid_md5(md5)
    want_path = core_ida_sync.normalize_binary_path(binary_path) if binary_path else ""

    if want_md5:
        md5_matches = [
            inst for inst in live
            if core_ida_sync.is_valid_md5((inst.get("metadata") or {}).get("md5")) == want_md5
        ]
        if len(md5_matches) == 1:
            return md5_matches[0]
        if len(md5_matches) > 1:
            ports = ", ".join(str(inst.get("port")) for inst in md5_matches)
            raise IDAError(
                f"Multiple IDA instances match MD5 {want_md5} (ports: {ports}); pass --ida-port.",
                code="IDA_AMBIGUOUS_INSTANCE",
            )
        # Only fall through to path when instances lacked valid MD5 metadata.
        any_md5 = any(core_ida_sync.is_valid_md5((inst.get("metadata") or {}).get("md5")) for inst in live)
        if any_md5:
            raise IDAError(
                f"No open IDA instance matches MD5 {want_md5}.",
                code="IDA_NOT_SAME_BINARY",
            )

    if want_path:
        path_matches = []
        for inst in live:
            cand = (
                (inst.get("metadata") or {}).get("path")
                or (inst.get("health") or {}).get("input_path")
                or inst.get("binary")
                or ""
            )
            if cand and core_ida_sync.normalize_binary_path(str(cand)) == want_path:
                path_matches.append(inst)
        if len(path_matches) == 1:
            return path_matches[0]
        if len(path_matches) > 1:
            ports = ", ".join(str(inst.get("port")) for inst in path_matches)
            raise IDAError(
                f"Multiple IDA instances match {binary_path!r} (ports: {ports}); pass --ida-port.",
                code="IDA_AMBIGUOUS_INSTANCE",
            )
        raise IDAError(
            f"No open IDA instance matches binary {binary_path!r}.",
            code="IDA_NOT_SAME_BINARY",
        )

    if len(live) == 1:
        return live[0]

    ports = ", ".join(f"{inst.get('port')} ({inst.get('binary') or 'unknown'})" for inst in live)
    raise IDAError(
        f"Multiple IDA instances are running ({ports}); pass --ida-port or --ida-url.",
        code="IDA_AMBIGUOUS_INSTANCE",
    )


def resolve_client(
    section: Optional[dict] = None,
    *,
    host: Optional[str] = None,
    port: Optional[int] = None,
    url: Optional[str] = None,
    timeout: float = READ_TIMEOUT,
    md5: str = "",
    binary_path: str = "",
) -> Tuple[Client, Dict[str, Any]]:
    """Resolve config, check opt-in, select instance, and return ``(Client, settings)``."""
    settings = resolve_config(section)
    require_enabled(settings)

    explicit_url = (url or "").strip()
    explicit_port = validate_raw_port(port) if port is not None else 0
    explicit_host = (host or "").strip()
    cfg_url = (settings.get("url") or "").strip()
    cfg_port = int(settings.get("port") or 0)
    eff_host = str(explicit_host or settings.get("host") or DEFAULT_HOST)
    allow_remote = bool(settings.get("allow_remote"))
    allow_unsafe = bool(settings.get("allow_unsafe"))

    if explicit_url:
        return (
            Client(
                url=explicit_url,
                timeout=timeout,
                allow_remote=allow_remote,
                allow_unsafe=allow_unsafe,
            ),
            settings,
        )

    if explicit_port:
        return (
            Client(
                host=eff_host,
                port=explicit_port,
                timeout=timeout,
                allow_remote=allow_remote,
                allow_unsafe=allow_unsafe,
            ),
            settings,
        )

    if explicit_host:
        if not cfg_port:
            validate_raw_port(raw_port_for_validation(section))
        return (
            Client(
                host=explicit_host,
                port=cfg_port or DEFAULT_PORT,
                timeout=timeout,
                allow_remote=allow_remote,
                allow_unsafe=allow_unsafe,
            ),
            settings,
        )

    if cfg_url:
        return (
            Client(
                url=cfg_url,
                timeout=timeout,
                allow_remote=allow_remote,
                allow_unsafe=allow_unsafe,
            ),
            settings,
        )

    if cfg_port:
        return (
            Client(
                host=eff_host,
                port=cfg_port,
                timeout=timeout,
                allow_remote=allow_remote,
                allow_unsafe=allow_unsafe,
            ),
            settings,
        )

    validate_raw_port(raw_port_for_validation(section))
    instances = discover_instances(allow_remote=allow_remote)
    configured_host = str((section or {}).get("host") or os.environ.get(ENV_HOST) or "").strip()
    if configured_host:
        want_host = connectable_host(configured_host).lower()
        instances = [inst for inst in instances if str(inst.get("host") or "").lower() == want_host]
        if not instances:
            raise IDAError(
                f"No running ida-pro-mcp instance found on configured host {configured_host!r}.",
                code="IDA_MISSING",
            )
    selected = select_instance(instances, md5=md5, binary_path=binary_path)
    return (
        Client(
            host=selected["host"],
            port=selected["port"],
            timeout=timeout,
            allow_remote=allow_remote,
            allow_unsafe=allow_unsafe,
        ),
        settings,
    )


# ------------------------------------------------ Phase 3: persistent exports


_IDALIB_EXPORT_SCRIPT = core_ida_sync.IDALIB_EXPORT_SCRIPT


def export_root() -> Path:
    """Base directory storing persistent IDA exports (``$GHYDRA_STATE_DIR/ida`` or ``~/.ghydra/ida``)."""
    base = (os.environ.get("GHYDRA_STATE_DIR") or "").strip() or os.path.join(
        os.path.expanduser("~"), ".ghydra"
    )
    return Path(base) / "ida"


def _atomic_write_text(dest: Path, filename: str, content: str) -> None:
    target = dest / filename
    if target.is_symlink():
        raise IDAError(f"Refusing to overwrite symlink {target}.", code="IDA_ERROR")
    resolved_root = dest.resolve()
    resolved_target = target.resolve()
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise IDAError(f"Refusing write outside IDA export root: {filename!r}.", code="IDA_ERROR") from exc
    tmp = dest / f".{os.path.basename(filename)}.tmp.{os.getpid()}.{uuid.uuid4().hex}"
    try:
        tmp.write_text(content, encoding="utf-8")
        os.replace(str(tmp), str(target))
    except OSError:
        try:
            if tmp.is_file() or tmp.is_symlink():
                tmp.unlink()
        except OSError:
            pass
        raise


def export_digest(
    binary_or_idb: str,
    *,
    md5: str = "",
    idb_path: str = "",
    image_base: Any = None,
) -> str:
    """Compute a stable 12-hex directory key scoped to binary/MD5 and optional IDB/image base."""
    clean_md5 = core_ida_sync.is_valid_md5(md5)
    norm_idb = core_ida_sync.normalize_binary_path(idb_path) if idb_path else ""
    b_space, b_ea = (
        core_ida_sync.parse_ea_with_space(image_base)
        if image_base not in (None, "")
        else (None, None)
    )
    has_scope = bool(norm_idb) or (b_ea is not None) or (b_space is not None)
    scope_sp = "" if (b_space is None or b_space.lower() == "ram") else b_space.lower()
    scope_ea = "" if b_ea is None else hex(b_ea)
    if clean_md5:
        key_text = f"{clean_md5}|{norm_idb}|{scope_sp}|{scope_ea}" if has_scope else clean_md5
        return hashlib.sha256(key_text.encode("utf-8")).hexdigest()[:12]
    path = os.path.abspath(os.path.expanduser(str(binary_or_idb or "")))
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = 0.0
    key_text = (
        f"{path}|{mtime}|{norm_idb}|{scope_sp}|{scope_ea}"
        if has_scope
        else f"{path}|{mtime}"
    )
    return hashlib.sha256(key_text.encode("utf-8")).hexdigest()[:12]


def export_work_dir(
    binary_or_idb: str,
    *,
    md5: str = "",
    idb_path: str = "",
    image_base: Any = None,
) -> Path:
    """Directory path ``<state_dir>/ida/<digest>`` for an IDA export."""
    return export_root() / export_digest(
        binary_or_idb,
        md5=md5,
        idb_path=idb_path,
        image_base=image_base,
    )


def safe_function_slug(name: str, addr: str = "") -> str:
    """Sanitize a function name into a safe single-segment filename stem."""
    return core_ida_sync.safe_function_slug(name, addr)


def format_disasm_lines(payload: Any) -> List[str]:
    """Normalize flat or nested ``ida-pro-mcp`` disassembly payloads to display lines."""
    if not isinstance(payload, dict):
        return []
    asm_obj = payload.get("asm")
    if isinstance(asm_obj, dict) and asm_obj.get("lines") is not None:
        raw_lines = asm_obj.get("lines")
    else:
        raw_lines = payload.get("lines")
    if not isinstance(raw_lines, list):
        return []

    formatted: List[str] = []
    for entry in raw_lines:
        if isinstance(entry, str):
            formatted.append(entry)
            continue
        if not isinstance(entry, dict):
            continue
        label = str(entry.get("label") or "").strip()
        if label:
            formatted.append(f"{label}:")
        ea = _norm_addr_str(entry.get("addr"))
        if ea and not ea.lower().startswith("0x") and all(c in "0123456789abcdefABCDEF" for c in ea):
            ea = "0x" + ea
        insn = str(entry.get("instruction") or entry.get("text") or "").strip()
        comment_parts: List[str] = []
        single_comment = str(entry.get("comment") or "").strip()
        if single_comment:
            comment_parts.append(single_comment)
        plural_comments = entry.get("comments")
        if isinstance(plural_comments, (list, tuple)):
            raw_comments = plural_comments
        elif isinstance(plural_comments, str):
            raw_comments = [plural_comments]
        else:
            raw_comments = []
        for value in raw_comments:
            text = str(value).strip() if value is not None else ""
            if text and text not in comment_parts:
                comment_parts.append(text)
        comment = "; ".join(comment_parts)
        line = f"{ea}: {insn}" if (ea and insn) else (insn or ea)
        if comment:
            line = f"{line}  ; {comment}" if line else f"; {comment}"
        if line:
            formatted.append(line)
    return formatted


def export_meta_path(directory: Path | str) -> Path:
    """Path to the ``.ghydra.json`` metadata sidecar inside an export folder."""
    return Path(directory) / EXPORT_META


def write_export_meta(directory: Path | str, binary: str, **extra: Any) -> None:
    """Write best-effort provenance sidecar ``.ghydra.json`` in *directory*."""
    dest = Path(directory)
    payload: Dict[str, Any] = {
        "binary": os.path.abspath(str(binary or "")),
        "created": time.time(),
    }
    try:
        payload["mtime"] = os.path.getmtime(payload["binary"])
        payload["size"] = os.path.getsize(payload["binary"])
    except OSError:
        pass
    payload.update(extra)
    _atomic_write_text(dest, EXPORT_META, json.dumps(payload, indent=2))


def read_export_meta(directory: Path | str) -> Dict[str, Any]:
    """Read ``.ghydra.json`` from *directory*, or return ``{}`` when absent."""
    dest = Path(directory)
    try:
        meta_path = _safe_export_file(dest, EXPORT_META)
        if meta_path.is_symlink():
            return {}
        data = json.loads(meta_path.read_text(encoding="utf-8"))
    except (IDAError, OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def index_records(directory: Path | str) -> List[Dict[str, Any]]:
    """Parse newline-terminated JSON objects from ``index.jsonl``."""
    dest = Path(directory)
    try:
        index_path = _safe_export_file(dest, "index.jsonl")
        if index_path.is_symlink():
            return []
        raw = index_path.read_text(encoding="utf-8")
    except (IDAError, OSError):
        return []
    records: List[Dict[str, Any]] = []
    for line in raw.splitlines(keepends=True):
        if not line.endswith("\n"):
            continue
        text = line.strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except ValueError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def _safe_lexical_export_entry(dest: Path, rel: Any) -> Optional[Path]:
    """Return a path validated to sit lexically inside *dest* before symlink/unlink checks."""
    rel_str = str(rel or "").strip()
    if not rel_str or os.path.isabs(rel_str) or rel_str.startswith(("/", "\\")) or _is_unsafe_path_chars(rel_str):
        return None
    norm_parts = [p for p in rel_str.replace("\\", "/").split("/") if p]
    if not norm_parts or any(p in (".", "..") for p in norm_parts):
        return None
    try:
        resolved_root = dest.resolve()
        parent_resolved = (dest / Path(*norm_parts[:-1])).resolve() if len(norm_parts) > 1 else resolved_root
        if parent_resolved != resolved_root:
            parent_resolved.relative_to(resolved_root)
    except (OSError, ValueError):
        return None
    return dest / Path(*norm_parts)


def _is_contained_export_file(dest: Path, rel: Any) -> bool:
    cand = _safe_lexical_export_entry(dest, rel)
    if cand is None or cand.is_symlink():
        return False
    try:
        safe_path = _safe_export_file(dest, str(rel))
    except IDAError:
        return False
    return not safe_path.is_symlink() and safe_path.is_file()


def export_state(directory: Path | str) -> Optional[Dict[str, Any]]:
    """Return export state summary, or None when absent or still streaming."""
    dest = Path(directory)
    if not dest.is_dir() or dest.is_symlink():
        return None
    if os.path.lexists(str(dest / ".streaming")):
        return None
    meta = read_export_meta(dest)
    if not meta:
        return None
    records = index_records(dest)
    if not records:
        return None
    names = [str(r.get("name") or r.get("addr") or "") for r in records if isinstance(r, dict)]
    addrs = [str(r.get("addr") or "") for r in records if isinstance(r, dict) and r.get("addr")]
    filtered = bool(meta.get("filtered"))
    max_fns = meta.get("max_functions")
    complete = bool(meta.get("complete")) if ("complete" in meta) else (not filtered and max_fns is None)
    all_asm_written = bool(records) and all(
        isinstance(r, dict)
        and bool(r.get("file_asm"))
        and not bool(r.get("asm_truncated"))
        and _is_contained_export_file(dest, r["file_asm"])
        for r in records
    )
    all_c_written = bool(records) and all(
        isinstance(r, dict)
        and bool(r.get("file_c"))
        and not bool(r.get("c_truncated"))
        and _is_contained_export_file(dest, r["file_c"])
        for r in records
    )
    include_disasm = (
        bool(meta.get("include_disasm")) and all_asm_written
        if "include_disasm" in meta
        else all_asm_written
    )
    c_complete = (
        bool(meta.get("c_complete")) and all_c_written
        if "c_complete" in meta
        else all_c_written
    )
    return {
        "dir": str(dest),
        "digest": dest.name,
        "binary": meta.get("binary") or "",
        "mtime": meta.get("mtime"),
        "size": meta.get("size"),
        "md5": meta.get("md5") or "",
        "idb_path": meta.get("idb_path") or "",
        "image_base": meta.get("image_base"),
        "backend": meta.get("backend") or "mcp",
        "created": meta.get("created"),
        "functions": len(records),
        "failed": int(meta.get("failed") or 0),
        "filtered": filtered,
        "max_functions": max_fns,
        "total_functions": meta.get("total_functions"),
        "complete": complete,
        "c_complete": c_complete,
        "include_disasm": include_disasm,
        "names": names,
        "addrs": addrs,
    }


def export_matches(state: Dict[str, Any], binary: str, *, md5: str = "") -> bool:
    """Return True when *state* matches *binary* by valid MD5 or normalized path+mtime(+size)."""
    req_md5 = core_ida_sync.is_valid_md5(md5)
    rec_md5 = core_ida_sync.is_valid_md5(state.get("md5"))
    if req_md5 and rec_md5:
        return req_md5 == rec_md5
    if req_md5 and not rec_md5 and state.get("mtime") is None:
        return False

    recorded = state.get("binary")
    if not recorded or not str(binary or "").strip():
        return False
    norm_rec = os.path.normcase(os.path.abspath(os.path.expanduser(str(recorded))))
    norm_cur = os.path.normcase(os.path.abspath(os.path.expanduser(str(binary or ""))))
    if norm_rec != norm_cur:
        return False

    recorded_mtime = state.get("mtime")
    if recorded_mtime is None:
        return False
    target_path = os.path.abspath(os.path.expanduser(str(binary or "")))
    try:
        current = os.path.getmtime(target_path)
        if abs(float(current) - float(recorded_mtime)) >= 1e-6:
            return False
        recorded_size = state.get("size")
        if recorded_size is not None:
            return os.path.getsize(target_path) == int(recorded_size)
        return True
    except (OSError, TypeError, ValueError):
        return False


def export_covers(
    state: Dict[str, Any],
    functions: Optional[List[str]],
    *,
    max_functions: Optional[int] = None,
    include_disasm: bool = False,
) -> bool:
    """Return True if an existing complete export satisfies *functions*, *max_functions*, and *include_disasm*."""
    return core_ida_sync.export_covers(
        state,
        functions,
        max_functions=max_functions,
        include_disasm=include_disasm,
    )


def list_exports() -> List[Dict[str, Any]]:
    """List complete or streaming IDA exports under ``export_root()``."""
    root = export_root()
    if not root.is_dir():
        return []
    out: List[Dict[str, Any]] = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir() or entry.is_symlink() or not DIGEST_RE.match(entry.name):
            continue
        streaming = (entry / ".streaming").is_file()
        meta = read_export_meta(entry)
        records = index_records(entry)
        if not records and not streaming:
            continue
        out.append({
            "digest": entry.name,
            "dir": str(entry),
            "binary": meta.get("binary") or "",
            "md5": meta.get("md5") or "",
            "backend": meta.get("backend") or "mcp",
            "functions": len(records),
            "failed": int(meta.get("failed") or 0),
            "filtered": bool(meta.get("filtered")),
            "streaming": streaming,
        })
    return out


def resolve_export_dir(directory_or_digest: str) -> Path:
    """Resolve a 12-hex digest under ``export_root()`` or an existing folder path."""
    raw = str(directory_or_digest or "").strip()
    if not raw:
        raise IDAError("Export digest or directory path is required.", code="IDA_NOT_FOUND")
    if DIGEST_RE.match(raw):
        root = export_root()
        candidate = root / raw
        if candidate.is_symlink() or not candidate.is_dir():
            raise IDAError(f"IDA export {raw!r} not found under {root}.", code="IDA_NOT_FOUND")
        try:
            candidate.resolve().relative_to(root.resolve())
        except ValueError as exc:
            raise IDAError(f"Refusing export directory outside root: {raw!r}.", code="IDA_ERROR") from exc
        return candidate
    candidate = Path(os.path.abspath(os.path.expanduser(raw)))
    if candidate.is_dir():
        return candidate
    raise IDAError(f"IDA export directory {raw!r} does not exist.", code="IDA_NOT_FOUND")


def _safe_export_file(root_dir: Path, filename: str) -> Path:
    resolved_root = root_dir.resolve()
    target = (resolved_root / filename).resolve()
    try:
        target.relative_to(resolved_root)
    except ValueError as exc:
        raise IDAError(f"Refusing path outside IDA export root: {filename!r}.", code="IDA_ERROR") from exc
    return target


def read_export(
    directory_or_digest: str,
    function: Optional[str] = None,
    artifact: str = "c",
    max_bytes: int = EXPORT_MAX_BYTES,
) -> Dict[str, Any]:
    """Read an artifact (``c``, ``asm``, ``index``, or ``readme``) from an IDA export."""
    art = str(artifact or "c").strip().lower()
    if art not in EXPORT_ARTIFACTS:
        raise IDAError(
            f"Unsupported artifact {artifact!r}; expected one of {EXPORT_ARTIFACTS}.",
            code="IDA_ERROR",
        )
    limit = max(1, int(max_bytes or EXPORT_MAX_BYTES))
    dest = resolve_export_dir(directory_or_digest)
    records = index_records(dest)

    if art == "index":
        kept: List[Dict[str, Any]] = []
        used = 2
        idx_truncated = False
        for rec in records:
            chunk_len = len(json.dumps(rec)) + (2 if kept else 0)
            if kept and used + chunk_len > limit:
                idx_truncated = True
                break
            kept.append(rec)
            used += chunk_len
        out_idx: Dict[str, Any] = {
            "digest": dest.name,
            "dir": str(dest),
            "artifact": "index",
            "total": len(records),
            "records": kept,
        }
        if idx_truncated:
            out_idx["truncated"] = True
        return out_idx

    if art == "readme":
        if not ((dest / EXPORT_META).is_file() or (dest / "index.jsonl").is_file()):
            raise IDAError(f"{dest} is not a valid IDA export directory.", code="IDA_NOT_FOUND")
        readme = _safe_export_file(dest, "README.md")
        if not readme.is_file():
            raise IDAError(f"README.md not found in {dest}.", code="IDA_NOT_FOUND")
        with open(readme, "rb") as rf:
            raw_bytes = rf.read(limit + 1)
        truncated = len(raw_bytes) > limit
        text = raw_bytes[:limit].decode("utf-8", errors="replace")
        return {
            "digest": dest.name,
            "dir": str(dest),
            "artifact": "readme",
            "truncated": truncated,
            "text": text,
        }

    wanted = str(function or "").strip()
    if not wanted:
        raise IDAError(f"Function name or address is required for artifact {art!r}.", code="IDA_NOT_FOUND")
    match, ambiguous = core_ida_sync.resolve_export_record(records, wanted)
    if ambiguous:
        candidates = ", ".join(f"{r.get('name')} ({r.get('addr')})" for r in ambiguous[:5])
        raise IDAError(
            f"Function {wanted!r} is ambiguous in IDA export {dest.name} (matches: {candidates}); "
            "specify exact name or address.",
            code="IDA_ERROR",
        )
    if match is None:
        raise IDAError(f"Function {wanted!r} not found in IDA export {dest.name}.", code="IDA_NOT_FOUND")

    key = "file_c" if art == "c" else "file_asm"
    rel_file = match.get(key)
    if not rel_file:
        raise IDAError(f"Artifact {art!r} not recorded for {wanted!r}.", code="IDA_NOT_FOUND")
    target_path = _safe_export_file(dest, str(rel_file))
    if not target_path.is_file():
        raise IDAError(f"Artifact file {target_path.name!r} is missing on disk.", code="IDA_NOT_FOUND")

    with open(target_path, "rb") as tf:
        raw_bytes = tf.read(limit + 1)
    byte_truncated = len(raw_bytes) > limit
    source_truncated = bool(match.get("asm_truncated")) if art == "asm" else bool(match.get("c_truncated"))
    truncated = byte_truncated or source_truncated
    text = raw_bytes[:limit].decode("utf-8", errors="replace")
    if source_truncated:
        banner = (
            "[export truncated: partial disassembly]"
            if art == "asm"
            else "[export truncated: partial decompilation]"
        )
        if banner not in text:
            text = f"{text.rstrip()}\n\n{banner}\n" if text.strip() else f"{banner}\n"
    res_doc: Dict[str, Any] = {
        "digest": dest.name,
        "dir": str(dest),
        "artifact": art,
        "function": match.get("name"),
        "addr": match.get("addr"),
        "file": str(target_path),
        "truncated": truncated,
        "text": text,
    }
    if source_truncated:
        res_doc["asm_truncated" if art == "asm" else "c_truncated"] = True
    return res_doc


def _write_export_readme(dest: Path, source_binary: str, md5: str, backend: str, records: List[Dict[str, Any]], failed: int) -> None:
    _atomic_write_text(
        dest,
        "README.md",
        core_ida_sync.render_export_readme(source_binary, md5, backend, records, failed),
    )


@contextmanager
def _export_marker_lock(dest: Path):
    """Serialize ``dest/.streaming`` claim, stale takeover, and release across threads and processes."""
    dest.mkdir(parents=True, exist_ok=True)
    lock_path = dest / ".streaming.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    locked = False
    try:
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
        except OSError:
            raise IDAError(
                f"An IDA export is already in progress for {dest}.",
                code="IDA_BUSY",
            ) from None
        yield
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


def _claim_export_marker(dest: Path) -> Tuple[Path, str]:
    """Atomically claim ``dest/.streaming`` or raise ``IDA_BUSY`` if a live writer owns it."""
    dest.mkdir(parents=True, exist_ok=True)
    marker = dest / ".streaming"
    token = uuid.uuid4().hex
    with _export_marker_lock(dest):
        for _attempt in range(2):
            try:
                fd = os.open(str(marker), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            except FileExistsError:
                owner_pid: Optional[int] = None
                worker_pid: Optional[int] = None
                empty_stale = False
                dangling_link = marker.is_symlink() and not marker.exists()
                if not dangling_link:
                    try:
                        raw_text = marker.read_text(encoding="utf-8")
                        if not raw_text.strip():
                            empty_stale = True
                        else:
                            raw = json.loads(raw_text)
                            if isinstance(raw, dict):
                                if isinstance(raw.get("pid"), int) and not isinstance(raw.get("pid"), bool):
                                    owner_pid = int(raw["pid"])
                                if isinstance(raw.get("worker_pid"), int) and not isinstance(raw.get("worker_pid"), bool):
                                    worker_pid = int(raw["worker_pid"])
                    except (OSError, ValueError):
                        pass
                owner_dead = owner_pid is not None and owner_pid != os.getpid() and not _pid_alive(owner_pid)
                worker_alive = worker_pid is not None and (worker_pid == os.getpid() or _pid_alive(worker_pid))
                if dangling_link or (empty_stale and marker.exists()) or (owner_dead and not worker_alive):
                    try:
                        marker.unlink()
                    except OSError:
                        pass
                    continue
                raise IDAError(
                    f"An IDA export is already in progress for {dest}.",
                    code="IDA_BUSY",
                ) from None
            marker_payload = (json.dumps({"pid": os.getpid(), "token": token, "started_at": time.time()}) + "\n").encode("utf-8")
            try:
                os.write(fd, marker_payload)
            finally:
                os.close(fd)
            return marker, token
    raise IDAError(
        f"An IDA export is already in progress for {dest}.",
        code="IDA_BUSY",
    )


def _update_export_marker_worker(marker: Path, token: str, worker_pid: int) -> None:
    """Record *worker_pid* inside ``marker`` when *token* still owns the claim."""
    if not marker.parent.is_dir():
        return
    with _export_marker_lock(marker.parent):
        try:
            raw = json.loads(marker.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(raw, dict) and raw.get("token") == token:
            raw["worker_pid"] = int(worker_pid)
            tmp_marker = marker.parent / f".streaming.tmp.{os.getpid()}.{uuid.uuid4().hex}"
            try:
                tmp_marker.write_text(json.dumps(raw) + "\n", encoding="utf-8")
                os.replace(str(tmp_marker), str(marker))
            except OSError:
                try:
                    if tmp_marker.is_file() or tmp_marker.is_symlink():
                        tmp_marker.unlink()
                except OSError:
                    pass


def _kill_process_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "posix" and getattr(proc, "pid", None):
            try:
                os.killpg(int(proc.pid), signal.SIGKILL)
            except (OSError, ValueError):
                proc.kill()
        else:
            proc.kill()
    except OSError:
        pass
    try:
        proc.communicate(timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass
    for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _run_idalib_subprocess(
    cmd: List[str],
    dest: Path,
    marker: Path,
    claim_token: str,
    *,
    timeout: int = 600,
) -> subprocess.CompletedProcess:
    """Run the idalib subprocess, tracking its worker PID in ``marker`` and reaping on abort."""
    popen_kwargs: Dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    proc = subprocess.Popen(cmd, **popen_kwargs)
    try:
        if getattr(proc, "pid", None):
            _update_export_marker_worker(marker, claim_token, int(proc.pid))
        stdout, stderr = proc.communicate(timeout=timeout)
    except BaseException:
        _kill_process_tree(proc)
        raise
    return subprocess.CompletedProcess(cmd, int(proc.returncode or 0), stdout, stderr)


def _release_export_marker(marker: Path, token: str) -> None:
    """Remove ``marker`` only if this caller still owns the claim token."""
    if not marker.parent.is_dir():
        return
    try:
        with _export_marker_lock(marker.parent):
            try:
                raw = json.loads(marker.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return
            if isinstance(raw, dict) and raw.get("token") == token:
                try:
                    marker.unlink()
                except OSError:
                    pass
    except (IDAError, OSError):
        pass


#: Persistent sidecars whose presence marks a directory as a previous IDA export.
_EXPORT_OWNERSHIP_MARKERS = ("index.jsonl", EXPORT_META, ".idalib_meta.json", ".idalib_md5", ".ghydra_attempt")


def _export_dir_owned(dest: Path) -> bool:
    """True when *dest* holds persistent evidence of a previous IDA export."""
    return any((dest / name).exists() for name in _EXPORT_OWNERSHIP_MARKERS)


def _guard_unowned_export_dir(dest: Path, *, force: bool = False) -> None:
    """Refuse to export into a directory holding unowned user files.

    A directory that never held an IDA export may be the user's working
    directory; exporting into it must not delete or overwrite what is already
    there. ``force=True`` proceeds alongside the files (slug allocation avoids
    every existing name, and an unowned README.md is preserved) but never
    removes them.
    """
    if force or not dest.is_dir() or _export_dir_owned(dest):
        return
    if os.path.lexists(str(dest / ".streaming")):
        return
    try:
        stray = sorted(
            child.name
            for child in dest.iterdir()
            if (child.suffix.lower() in (".c", ".asm") or child.name.lower() == "readme.md")
            and (child.is_file() or child.is_symlink())
        )
    except OSError:
        return
    if stray:
        shown = ", ".join(stray[:5]) + (" ..." if len(stray) > 5 else "")
        raise IDAError(
            f"Refusing to export into {dest}: the directory holds unowned files ({shown}). "
            "Use an empty directory or an existing IDA export directory, or pass force=True "
            "to export alongside them without overwriting.",
            code="IDA_ERROR",
        )


def _preserve_unowned_readme(dest: Path) -> None:
    """Move an unowned user ``README.md`` aside before the bundle publishes its own."""
    if not dest.is_dir() or _export_dir_owned(dest):
        return
    try:
        readme = next(
            (c for c in dest.iterdir() if c.name.lower() == "readme.md" and (c.is_file() or c.is_symlink())),
            None,
        )
    except OSError:
        return
    if readme is None:
        return
    target = dest / "README.md.user"
    counter = 2
    while target.exists() or target.is_symlink():
        target = dest / f"README.md.user-{counter}"
        counter += 1
    try:
        readme.rename(target)
    except OSError as exc:
        raise IDAError(
            f"Refusing to export into {dest}: could not preserve the unowned README.md ({exc}).",
            code="IDA_ERROR",
        ) from exc


def _read_attempt_manifest(dest: Path) -> List[str]:
    """Filenames recorded by a crashed idalib worker's ``.ghydra_attempt`` manifest."""
    try:
        raw = (dest / ".ghydra_attempt").read_text(encoding="utf-8")
    except OSError:
        return []
    return [line.strip() for line in raw.splitlines() if line.strip()]


def _invalidate_export_bundle(dest: Path, *, attempt_files: Iterable[str] = ()) -> None:
    """Remove export-owned artifacts before overwriting; never touch unowned files.

    Cleanup is restricted to artifacts listed by the previous ``index.jsonl``,
    files created by the current attempt (*attempt_files* / the idalib worker's
    ``.ghydra_attempt`` manifest), and the bundle's own sidecars. A ``README.md``
    is only removed when the directory actually held an export.
    """
    owned = _export_dir_owned(dest)
    rels: List[str] = []
    for rec in index_records(dest):
        for key in ("file_c", "file_asm"):
            rel = rec.get(key)
            if rel:
                rels.append(str(rel))
    rels.extend(str(rel) for rel in attempt_files if rel)
    for rel in rels:
        lexical = _safe_lexical_export_entry(dest, rel)
        if lexical is None:
            continue
        try:
            if lexical.is_symlink():
                lexical.unlink()
                continue
            artifact = _safe_export_file(dest, str(rel))
            if artifact.is_file():
                artifact.unlink()
        except (IDAError, OSError):
            pass
    for name in ("index.jsonl", EXPORT_META, "README.md", ".idalib_meta.json", ".idalib_md5", ".ghydra_attempt"):
        if name == "README.md" and not owned:
            continue
        try:
            p = dest / name
            if p.is_symlink() or p.is_file():
                p.unlink()
        except OSError:
            pass


def _collect_mcp_export_functions(
    client: Client,
    wanted: List[str],
    max_functions: int,
    *,
    max_pages: Optional[int] = None,
) -> Tuple[List[Dict[str, Any]], Optional[int], bool]:
    """Page/resolve functions from *client*, applying *wanted* filters before *max_functions*."""
    if isinstance(max_functions, bool):
        raise IDAError(f"Invalid max_functions {max_functions!r}.", code="IDA_ERROR")
    raw_limit = int(max_functions)
    limit: Optional[int] = None if raw_limit < 0 else raw_limit
    wanted_set = set(wanted)
    wanted_lower = {w.lower() for w in wanted}
    selected: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()
    total_functions: Optional[int] = None
    offset = 0
    has_more = False
    page_cap = max(1, int(max_pages)) if max_pages is not None else max(1000, (limit or 1000) + 100)

    def _fn_key(fn: Dict[str, Any]) -> str:
        raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
        addr = str(raw_addr).strip().lower() if raw_addr not in (None, "") else ""
        return addr or str(fn.get("name") or "").strip().lower()

    wanted_ea_by_target = {}
    for w in wanted:
        w_low = w.lower()
        wanted_ea_by_target[w] = (
            core_ida_sync.parse_ea(w) if (w_low.startswith("0x") or ":" in w) else None
        )
    wanted_eas = {ea for ea in wanted_ea_by_target.values() if ea is not None}
    all_wanted_are_eas = bool(wanted) and all(wanted_ea_by_target[w] is not None for w in wanted)

    def _matches(fn: Dict[str, Any]) -> bool:
        if not wanted_set:
            return True
        name = str(fn.get("name") or "").strip()
        raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
        addr = _norm_addr_str(raw_addr)
        if (
            name in wanted_set
            or name.lower() in wanted_lower
            or addr in wanted_set
            or addr.lower() in wanted_lower
        ):
            return True
        if addr and wanted_eas:
            fn_ea = core_ida_sync.parse_ea(addr)
            if fn_ea is not None and fn_ea in wanted_eas:
                return True
        return False

    matched_targets: set[str] = set()
    exact_matched_targets: set[str] = set()
    for _page in range(page_cap):
        if limit == 0:
            break
        if wanted_set:
            page_count = max(limit or 500, 500)
        elif limit is None:
            page_count = 1000
        else:
            page_count = min(max(limit - len(selected), 1), 1000)
        fn_res = client.functions(offset=offset, count=page_count, fetch_full=True)
        fn_page = core_ida_sync.normalize_page_payload(fn_res.get("data"), item_key="data")
        if fn_page.get("error"):
            err = str(fn_page["error"])
            raise IDAError(err, code=_classify_error_message(err))
        if fn_res.get("truncated") or fn_page.get("truncated"):
            raise IDAError(
                "IDA list_funcs page was truncated and full listing could not be fetched.",
                code="IDA_TRUNCATED",
            )
        fn_cursor = fn_page.get("cursor")
        cursor_done = isinstance(fn_cursor, dict) and fn_cursor.get("done") is True
        if isinstance(fn_cursor, dict) and fn_cursor.get("cancelled") is True:
            raise IDAError(
                "IDA list_funcs returned an incomplete or cancelled cursor.",
                code="IDA_TRUNCATED",
            )
        nxt_int = core_ida_sync.next_disasm_offset(fn_page, offset)
        if nxt_int is None and core_ida_sync.cursor_incomplete(fn_page, offset):
            raise IDAError(
                "IDA list_funcs returned an incomplete or cancelled cursor.",
                code="IDA_TRUNCATED",
            )
        fn_items = fn_page.get("data") if isinstance(fn_page.get("data"), list) else []
        raw_total = fn_page.get("total")
        if total_functions is None and isinstance(raw_total, int) and not isinstance(raw_total, bool):
            total_functions = int(raw_total)

        added_this_page = 0
        for fn in fn_items:
            if not isinstance(fn, dict):
                continue
            key = _fn_key(fn)
            is_new = not (key and key in seen_keys)
            if not _matches(fn):
                continue
            if not is_new:
                continue
            if key:
                seen_keys.add(key)
            selected.append(fn)
            added_this_page += 1
            name = str(fn.get("name") or "").strip()
            raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
            addr = _norm_addr_str(raw_addr)
            fn_ea = core_ida_sync.parse_ea(addr) if addr else None
            if name:
                matched_targets.add(name.lower())
            if addr:
                matched_targets.add(addr.lower())
            if wanted_set:
                for w in wanted:
                    w_ea = wanted_ea_by_target[w]
                    if (
                        name == w
                        or (addr and addr.lower() == w.lower())
                        or (w_ea is not None and fn_ea is not None and fn_ea == w_ea)
                    ):
                        exact_matched_targets.add(w)
            elif limit is not None and len(selected) >= limit:
                break

        if not wanted_set and limit is not None and len(selected) >= limit:
            has_more = (nxt_int is not None) or (
                total_functions is not None and len(selected) < total_functions
            )
            break
        if all_wanted_are_eas and wanted_set.issubset(exact_matched_targets):
            break
        if nxt_int is not None and not fn_items:
            raise IDAError(
                "IDA list_funcs returned an empty page before reaching the next offset.",
                code="IDA_TRUNCATED",
            )
        if nxt_int is None:
            if (
                not cursor_done
                and total_functions is not None
                and fn_items
                and (offset + len(fn_items)) < total_functions
            ):
                offset += len(fn_items)
                continue
            has_more = False
            break
        offset = nxt_int
    else:
        if not wanted_set:
            raise IDAError(
                f"IDA list_funcs exceeded {page_cap} pages before reaching requested max_functions={raw_limit}.",
                code="IDA_ERROR",
            )
        has_more = True

    if wanted_set and not wanted_set.issubset(exact_matched_targets):
        for target in wanted:
            if target in exact_matched_targets:
                continue
            try:
                res = client.call_tool("lookup_funcs", {"queries": target}, fetch_full=True)
            except IDAError as exc:
                if exc.code == ERROR_IDA_NOT_FOUND:
                    continue
                raise
            data = res.get("data")
            items = data.get("result") if isinstance(data, dict) and isinstance(data.get("result"), list) else data
            if not isinstance(items, list):
                continue
            for entry in items:
                if not isinstance(entry, dict) or entry.get("error"):
                    continue
                fn = entry.get("fn")
                if not isinstance(fn, dict):
                    continue
                key = _fn_key(fn)
                if key and key in seen_keys:
                    continue
                if key:
                    seen_keys.add(key)
                selected.append(fn)

    eff_limit = len(selected) if limit is None else limit
    selected = core_ida_sync.select_filtered_functions(selected, wanted, eff_limit) if wanted_set else selected[:eff_limit]
    if limit == 0 or wanted_set:
        complete = False
    elif total_functions is not None:
        complete = len(selected) >= total_functions
    elif limit is None:
        complete = not has_more
    else:
        complete = (not has_more) and len(selected) < limit
    return selected, total_functions, complete


def _fetch_full_decompile_code(
    client: Client,
    addr: str,
    *,
    page_size: int = 5000,
    max_pages: int = 50,
) -> Tuple[str, bool]:
    """Follow ``decompile`` cursor pagination; returns ``(code, truncated)``."""
    chunks: List[str] = []
    offset = 0
    for _page in range(max_pages):
        dec = client.decompile(addr, include_addresses=True, max_lines=page_size, offset=offset, fetch_full=True)
        if dec.get("truncated"):
            raise IDAError(
                f"IDA decompile output for {addr} was truncated and could not be fetched in full.",
                code="IDA_TRUNCATED",
            )
        dec_data = dec.get("data") if isinstance(dec.get("data"), dict) else {}
        if dec_data.get("error"):
            err = str(dec_data["error"])
            raise IDAError(err, code=_classify_error_message(err))
        cursor = dec_data.get("cursor")
        cursor_done = isinstance(cursor, dict) and cursor.get("done") is True
        cancelled = isinstance(cursor, dict) and cursor.get("cancelled") is True
        nxt = core_ida_sync.next_disasm_offset(dec_data, offset)
        incomplete = core_ida_sync.cursor_incomplete(dec_data, offset)
        if dec_data.get("truncated") and nxt is None and not cursor_done:
            raise IDAError(
                f"IDA decompile output for {addr} was truncated and could not be fetched in full.",
                code="IDA_TRUNCATED",
            )
        chunk = str(dec_data.get("code") or "")
        if chunk:
            chunks.append(chunk)
        if cancelled:
            return ("\n".join(chunks), True)
        if nxt is None:
            return ("\n".join(chunks), incomplete)
        offset = nxt
    return ("\n".join(chunks), True)


def _fetch_full_disasm_lines(
    client: Client,
    addr: str,
    *,
    page_size: int = 5000,
    max_pages: int = 50,
) -> Tuple[List[str], bool]:
    """Fetch paginated disassembly lines from *client.disasm* until cursor done."""
    all_lines: List[str] = []
    offset = 0
    for _page in range(max_pages):
        dis = client.disasm(addr, max_instructions=page_size, offset=offset, fetch_full=True)
        dis_data = dis.get("data") if isinstance(dis.get("data"), dict) else {}
        asm_obj = dis_data.get("asm") if isinstance(dis_data.get("asm"), dict) else {}
        if dis_data.get("error") or asm_obj.get("error"):
            err = str(dis_data.get("error") or asm_obj.get("error"))
            raise IDAError(err, code=_classify_error_message(err))
        cursor = dis_data.get("cursor")
        asm_cursor = asm_obj.get("cursor")
        cursor_done = (
            (isinstance(cursor, dict) and cursor.get("done") is True)
            or (isinstance(asm_cursor, dict) and asm_cursor.get("done") is True)
        )
        cancelled = (
            (isinstance(cursor, dict) and cursor.get("cancelled") is True)
            or (isinstance(asm_cursor, dict) and asm_cursor.get("cancelled") is True)
        )
        nxt = core_ida_sync.next_disasm_offset(dis_data, offset)
        incomplete = core_ida_sync.cursor_incomplete(dis_data, offset)
        if dis.get("truncated") or (
            (dis_data.get("truncated") or asm_obj.get("truncated")) and nxt is None and not cursor_done
        ):
            raise IDAError(
                f"IDA disasm output for {addr} was truncated and could not be fetched in full.",
                code="IDA_TRUNCATED",
            )
        lines = format_disasm_lines(dis_data)
        if lines:
            all_lines.extend(lines)
        if cancelled:
            return all_lines, True
        if nxt is None:
            return all_lines, incomplete
        offset = nxt
    return all_lines, True


def export_database(
    client: Optional[Client] = None,
    *,
    output: Optional[str] = None,
    binary: str = "",
    functions: Optional[List[str]] = None,
    max_functions: int = 500,
    include_disasm: bool = True,
    backend: str = "mcp",
    idb_path: str = "",
    force: bool = False,
) -> Dict[str, Any]:
    """Export IDA decompilation and disassembly to a cached ``index.jsonl`` bundle."""
    mode = str(backend or "mcp").strip().lower()
    if mode not in ("mcp", "idalib"):
        raise IDAError(f"Unsupported IDA export backend {backend!r}; expected 'mcp' or 'idalib'.", code="IDA_ERROR")

    wanted = [str(f).strip() for f in (functions or []) if str(f).strip()]

    if mode == "idalib":
        if isinstance(max_functions, bool):
            raise IDAError(f"Invalid max_functions {max_functions!r}.", code="IDA_ERROR")
        max_fns_int = int(max_functions)
        raw_target = str(idb_path or binary or "").strip()
        if not raw_target:
            raise IDAError(
                "Target binary or IDB path is required for idalib export.",
                code="IDA_NOT_FOUND",
            )
        target = os.path.abspath(os.path.expanduser(raw_target))
        if not os.path.isfile(target):
            raise IDAError(
                f"Target binary or IDB file does not exist for idalib export: {idb_path or binary!r}.",
                code="IDA_NOT_FOUND",
            )
        dest = (
            Path(os.path.abspath(os.path.expanduser(output)))
            if output
            else export_work_dir(target, idb_path=target)
        )
        _guard_unowned_export_dir(dest, force=force)
        existing = None if force else export_state(dest)
        if (
            existing
            and export_matches(existing, target)
            and core_ida_sync.export_session_matches(
                existing, idb_path=target, allow_unrequested_base=True
            )
            and export_covers(existing, wanted, max_functions=max_fns_int, include_disasm=include_disasm)
        ):
            return {**existing, "reused": True}

        marker, claim_token = _claim_export_marker(dest)
        try:
            _preserve_unowned_readme(dest)
            _invalidate_export_bundle(dest)
            py_exe = os.environ.get(ENV_IDALIB_PYTHON, "").strip() or sys.executable
            try:
                proc = _run_idalib_subprocess(
                    [
                        py_exe, "-c", _IDALIB_EXPORT_SCRIPT,
                        target, str(dest), json.dumps(wanted), str(max_fns_int),
                        "1" if include_disasm else "0", claim_token,
                    ],
                    dest,
                    marker,
                    claim_token,
                    timeout=600,
                )
            except subprocess.TimeoutExpired as exc:
                raise IDAError(
                    "Offline idalib export timed out.",
                    code="IDA_TIMEOUT",
                ) from exc
            except OSError as exc:
                raise IDAError(
                    f"Failed to launch idalib Python interpreter {py_exe!r}: {exc}",
                    code=ERROR_IDA_MISSING if isinstance(exc, FileNotFoundError) else ERROR_IDA_ERROR,
                ) from exc
            if proc.returncode != 0:
                stderr = (proc.stderr or "").strip()
                if "MISSING_IDAPRO" in stderr or proc.returncode == 12:
                    raise IDAError(
                        "idalib ('idapro' Python package) is not installed in this environment; "
                        "set GHYDRA_IDA_PYTHON or use --backend mcp with ida-pro-mcp.",
                        code="IDA_MISSING",
                    )
                if "lock" in stderr.lower():
                    raise IDAError(f"IDB appears locked by another IDA instance: {stderr}", code="IDA_IDB_LOCKED")
                raise IDAError(f"idalib export failed (exit {proc.returncode}): {stderr or proc.stdout}", code="IDA_ERROR")
            records = index_records(dest)
            failed = sum(
                1
                for r in records
                if not r.get("file_c")
                or bool(r.get("c_truncated"))
                or (
                    include_disasm
                    and (not r.get("file_asm") or bool(r.get("asm_truncated")))
                )
            )
            actual_disasm = bool(include_disasm) and bool(records) and all(
                bool(r.get("file_asm"))
                and not bool(r.get("asm_truncated"))
                and _is_contained_export_file(dest, r["file_asm"])
                for r in records
            )
            actual_c = bool(records) and all(
                bool(r.get("file_c"))
                and not bool(r.get("c_truncated"))
                and _is_contained_export_file(dest, r["file_c"])
                for r in records
            )
            md5 = ""
            idalib_image_base = None
            total_functions: Optional[int] = None
            complete = (not wanted) and (max_fns_int < 0 or len(records) < max_fns_int)
            meta_file = dest / ".idalib_meta.json"
            try:
                if meta_file.is_file():
                    meta_extra = json.loads(meta_file.read_text(encoding="utf-8"))
                    if isinstance(meta_extra, dict):
                        md5 = core_ida_sync.is_valid_md5(meta_extra.get("md5"))
                        idalib_image_base = meta_extra.get("image_base")
                        if meta_extra.get("total_functions") is not None:
                            total_functions = int(meta_extra["total_functions"])
                        if "complete" in meta_extra:
                            complete = bool(meta_extra["complete"])
                    meta_file.unlink()
            except (OSError, ValueError):
                pass
            md5_file = dest / ".idalib_md5"
            try:
                if md5_file.is_file():
                    if not md5:
                        md5 = core_ida_sync.is_valid_md5(md5_file.read_text(encoding="utf-8"))
                    md5_file.unlink()
            except OSError:
                pass
            _write_export_readme(dest, target, md5, "idalib", records, failed)
            write_export_meta(
                dest,
                target,
                md5=md5,
                idb_path=target,
                image_base=idalib_image_base,
                backend="idalib",
                failed=failed,
                filtered=bool(wanted),
                max_functions=max_fns_int,
                total_functions=total_functions,
                complete=complete,
                c_complete=actual_c,
                include_disasm=actual_disasm,
            )
            try:
                (dest / ".ghydra_attempt").unlink()
            except OSError:
                pass
        except BaseException:
            _invalidate_export_bundle(dest, attempt_files=_read_attempt_manifest(dest))
            raise
        finally:
            _release_export_marker(marker, claim_token)
        state = export_state(dest) or {
            "dir": str(dest), "digest": dest.name, "binary": target, "backend": "idalib",
            "functions": 0, "failed": 0, "filtered": bool(wanted),
        }
        return {**state, "reused": False}

    if client is None:
        raise IDAError("An active ida-pro-mcp Client is required for backend='mcp'.", code="IDA_MISSING")

    health = client.health(require_idle=False)
    meta = client.metadata()
    source_binary = str(binary or meta.get("path") or health.get("input_path") or health.get("idb_path") or "ida")
    md5 = core_ida_sync.is_valid_md5(meta.get("md5"))
    idb_identity = str(
        health.get("idb_path")
        or meta.get("idb_path")
        or meta.get("path")
        or source_binary
        or ""
    )
    image_base = meta.get("base") if meta.get("base") not in (None, "") else health.get("imagebase")
    dest = (
        Path(os.path.abspath(os.path.expanduser(output)))
        if output
        else export_work_dir(source_binary, md5=md5, idb_path=idb_identity, image_base=image_base)
    )
    _guard_unowned_export_dir(dest, force=force)

    existing = None if force else export_state(dest)
    provenance_ok = bool(existing and export_matches(existing, source_binary, md5=md5))
    session_ok = bool(
        existing
        and core_ida_sync.export_session_matches(
            existing, idb_path=idb_identity, image_base=image_base
        )
    )
    if (
        existing
        and provenance_ok
        and session_ok
        and export_covers(existing, wanted, max_functions=max_functions, include_disasm=include_disasm)
    ):
        return {**existing, "reused": True}

    selected, total_functions, complete = _collect_mcp_export_functions(client, wanted, max_functions)

    marker, claim_token = _claim_export_marker(dest)
    records: List[Dict[str, Any]] = []
    attempt_files: List[str] = []
    failed = 0
    seen_slugs: set[str] = set()
    batch_map: Dict[str, Dict[str, Any]] = {}
    batch_addrs = [
        _norm_addr_str(fn.get("addr") if fn.get("addr") is not None else fn.get("address"))
        for fn in selected
        if (fn.get("addr") if fn.get("addr") is not None else fn.get("address")) not in (None, "")
    ]
    try:
        _preserve_unowned_readme(dest)
        _invalidate_export_bundle(dest)
        try:
            seen_slugs.update(core_ida_sync.existing_export_stems(child.name for child in dest.iterdir()))
        except OSError:
            pass
        for idx in range(0, len(batch_addrs), 20):
            chunk = batch_addrs[idx:idx + 20]
            try:
                res = client.export_funcs(chunk, fmt="json", fetch_full=True)
            except IDAError as exc:
                if exc.code in _FATAL_TRANSPORT_CODES:
                    raise
                break
            payload = res.get("data") if isinstance(res.get("data"), dict) else {}
            if (
                res.get("truncated")
                or payload.get("truncated")
                or payload.get("error")
                or core_ida_sync.cursor_incomplete(payload, 0)
                or core_ida_sync.next_disasm_offset(payload, 0) is not None
            ):
                continue
            entries = payload.get("functions") if isinstance(payload.get("functions"), list) else []
            for entry in entries:
                raw_e_addr = entry.get("addr") if isinstance(entry, dict) else None
                if raw_e_addr in (None, "") and isinstance(entry, dict):
                    raw_e_addr = entry.get("address")
                if (
                    not isinstance(entry, dict)
                    or raw_e_addr in (None, "")
                    or entry.get("truncated")
                    or entry.get("c_truncated")
                    or entry.get("asm_truncated")
                    or core_ida_sync.cursor_incomplete(entry, 0)
                    or core_ida_sync.next_disasm_offset(entry, 0) is not None
                ):
                    continue
                asm_entry = entry.get("asm")
                if isinstance(asm_entry, dict) and (
                    asm_entry.get("error")
                    or asm_entry.get("truncated")
                    or core_ida_sync.cursor_incomplete(asm_entry, 0)
                    or core_ida_sync.next_disasm_offset(asm_entry, 0) is not None
                ):
                    continue
                e_str = _norm_addr_str(raw_e_addr)
                if not e_str:
                    continue
                batch_map[e_str.lower()] = entry
                e_ea = core_ida_sync.parse_ea(e_str)
                if e_ea is not None:
                    batch_map[hex(e_ea)] = entry

        for fn in selected:
            raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
            addr = _norm_addr_str(raw_addr)
            name = str(fn.get("name") or addr)
            slug = core_ida_sync.allocate_unique_slug(name, addr, seen_slugs)

            fn_failed = False
            c_truncated = False
            fn_ea = core_ida_sync.parse_ea(addr) if addr else None
            batched = batch_map.get(addr.lower()) or (batch_map.get(hex(fn_ea)) if fn_ea is not None else None)
            file_c: Optional[str] = f"{slug}.c"
            batched_code = str(batched.get("code") or "") if (batched is not None and not batched.get("error")) else ""
            if batched_code:
                _atomic_write_text(dest, file_c, batched_code + ("\n" if not batched_code.endswith("\n") else ""))
                attempt_files.append(file_c)
            else:
                try:
                    code, c_truncated = _fetch_full_decompile_code(client, addr)
                    if code:
                        _atomic_write_text(dest, file_c, code + ("\n" if not code.endswith("\n") else ""))
                        attempt_files.append(file_c)
                    else:
                        file_c = None
                        fn_failed = True
                except IDAError as exc:
                    if exc.code == "IDA_TRUNCATED" or exc.code in _FATAL_TRANSPORT_CODES:
                        raise
                    file_c = None
                    fn_failed = True
            if c_truncated:
                fn_failed = True

            file_asm: Optional[str] = None
            asm_truncated = False
            if include_disasm:
                batched_asm_used = False
                if batched is not None and not batched.get("error") and batched.get("asm"):
                    raw_asm = batched.get("asm")
                    if isinstance(raw_asm, str):
                        asm_text = raw_asm if raw_asm.endswith("\n") else raw_asm + "\n"
                    else:
                        lines = format_disasm_lines(raw_asm if isinstance(raw_asm, dict) else {"lines": raw_asm})
                        asm_text = ("\n".join(lines) + "\n") if lines else ""
                    if asm_text:
                        file_asm = f"{slug}.asm"
                        _atomic_write_text(dest, file_asm, asm_text)
                        attempt_files.append(file_asm)
                        batched_asm_used = True
                if not batched_asm_used:
                    try:
                        lines, asm_truncated = _fetch_full_disasm_lines(client, addr)
                        if lines:
                            file_asm = f"{slug}.asm"
                            _atomic_write_text(dest, file_asm, "\n".join(lines) + "\n")
                            attempt_files.append(file_asm)
                    except IDAError as exc:
                        if exc.code == "IDA_TRUNCATED" or exc.code in _FATAL_TRANSPORT_CODES:
                            raise
                        file_asm = None
                if file_asm is None or asm_truncated:
                    fn_failed = True

            if fn_failed:
                failed += 1

            rec: Dict[str, Any] = {
                "addr": addr,
                "name": name,
                "slug": slug,
                "file_c": file_c,
                "file_asm": file_asm,
            }
            if c_truncated:
                rec["c_truncated"] = True
            if asm_truncated:
                rec["asm_truncated"] = True
            records.append(rec)

        actual_disasm = bool(include_disasm) and bool(records) and all(
            bool(r.get("file_asm"))
            and not bool(r.get("asm_truncated"))
            and _is_contained_export_file(dest, r["file_asm"])
            for r in records
        )
        actual_c = bool(records) and all(
            bool(r.get("file_c"))
            and not bool(r.get("c_truncated"))
            and _is_contained_export_file(dest, r["file_c"])
            for r in records
        )
        _atomic_write_text(
            dest,
            "index.jsonl",
            "".join(json.dumps(rec) + "\n" for rec in records),
        )
        _write_export_readme(dest, source_binary, md5, "mcp", records, failed)
        write_export_meta(
            dest,
            source_binary,
            md5=md5,
            idb_path=idb_identity,
            image_base=image_base,
            backend="mcp",
            failed=failed,
            filtered=bool(wanted),
            max_functions=int(max_functions),
            total_functions=total_functions,
            complete=complete,
            c_complete=actual_c,
            include_disasm=actual_disasm,
        )
    except BaseException:
        _invalidate_export_bundle(dest, attempt_files=attempt_files)
        raise
    finally:
        _release_export_marker(marker, claim_token)

    state = export_state(dest) or {
        "dir": str(dest), "digest": dest.name, "binary": source_binary, "md5": md5,
        "backend": "mcp", "functions": len(records), "failed": failed, "filtered": bool(wanted),
    }
    return {**state, "reused": False}
