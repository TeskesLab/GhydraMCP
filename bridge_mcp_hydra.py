# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "mcp>=1.30.0,<2",
#     "requests==2.32.3",
# ]
# ///
# GhydraMCP Bridge for Ghidra HATEOAS API - Optimized for MCP integration
# Provides namespaced tools for interacting with Ghidra's reverse engineering capabilities
import base64
from contextlib import contextmanager
import functools
import hashlib
import ipaddress
import math
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from difflib import SequenceMatcher, unified_diff
from pathlib import Path
from threading import Lock
from typing import Annotated, Dict, List, Optional, Union, Any
from urllib.parse import parse_qsl, quote, unquote, unquote_plus, urlencode, urlparse, urlunparse

import requests
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.resources import FunctionResource
from mcp.server.fastmcp.utilities.func_metadata import FuncMetadata
from pydantic import AnyUrl, BeforeValidator, StrictBool

# ================= Core Infrastructure =================

ALLOWED_ORIGINS = os.environ.get(
    "GHIDRA_ALLOWED_ORIGINS", "http://localhost").split(",")

active_instances: Dict[int, dict] = {}
instances_lock = Lock()
_scan_lock = Lock()
_last_quick_scan = 0.0
DEFAULT_GHIDRA_PORT = 8192
DEFAULT_GHIDRA_HOST = "localhost"
# The plugin walks up to MAX_PORT_ATTEMPTS ports from DEFAULT_PORT (8192-8447).
# The full sweep has to reach every port the plugin can bind: an instance above
# 8211 used to need manual registration. The probes run concurrently (16
# workers), so the wider range costs batches, not one round trip per port.
MAX_PORT_ATTEMPTS = 256
QUICK_DISCOVERY_RANGE = range(DEFAULT_GHIDRA_PORT, DEFAULT_GHIDRA_PORT+10)
FULL_DISCOVERY_RANGE = range(DEFAULT_GHIDRA_PORT,
                            DEFAULT_GHIDRA_PORT + MAX_PORT_ATTEMPTS)

# A live Ghidra plugin on the local host answers /plugin-version in
# milliseconds. The timeout only bounds what a closed port costs, and on a host
# whose firewall drops the packets instead of refusing them that is the whole
# cost of the scan.
DISCOVERY_PROBE_TIMEOUT = 0.2

# How long a quick scan stays valid: a burst of instances_list calls shares
# one scan instead of paying the probe timeout each time.
QUICK_SCAN_TTL = 1.0

BRIDGE_VERSION = "v3.4.0"
REQUIRED_API_VERSION = 3000

DEFAULT_TIMEOUT = int(os.environ.get("GHIDRA_TIMEOUT", "900"))
DEFAULT_DECOMPILATION_TIMEOUT = int(
    os.environ.get("GHIDRA_DECOMP_TIMEOUT", str(max(DEFAULT_TIMEOUT, 1200)))
)

# How many functions one batch may ask for. The server refuses a longer one,
# so the deadline of a batch is sized for the batch it will actually accept.
MAX_BATCH_TARGETS = 200

current_instance_port = DEFAULT_GHIDRA_PORT

# The tools answer in text, because a human - or an LLM - reads a table
# better than a JSON envelope. A machine wants the envelope itself, so
# GHYDRA_MCP_OUTPUT=json hands it the raw response as one JSON document.
# The default stays text: that is the contract the agents are written against.
RAW_OUTPUT = os.environ.get("GHYDRA_MCP_OUTPUT", "").strip().lower() in ("json", "raw")

# ================= HTTP session =================

_http_local = threading.local()


def _http_session() -> requests.Session:
    """Return the calling thread's HTTP session.

    A session pools the connection to the Ghidra instance, so a run of tool
    calls reuses one connection instead of opening a new one per request.
    Measured against a local instance: median 3.1 ms -> 1.6 ms per request,
    and the p95 tail 12.3 ms -> 1.9 ms.

    The session is per thread because requests.Session is not thread-safe and
    the bridge runs a discovery thread next to the request path.

    The optional bearer token is applied here, on every call, so the value the
    environment carries right now is the one that is used and every direct call
    site is covered — instance registration, the discovery scan and the health
    check reach the plugin through this session without going through
    ``_make_request``, and a token-protected instance answers them 401 otherwise.
    """
    session = getattr(_http_local, "session", None)
    if session is None:
        session = requests.Session()
        _http_local.session = session
    token = _auth_token()
    if token:
        session.headers["Authorization"] = f"Bearer {token}"
    else:
        session.headers.pop("Authorization", None)
    return session


# ================= Kuna integration =================
# Kuna (https://github.com/Noelo-Lab/kuna) is a standalone decompiler CLI.
# The bridge shells out to it, so the kuna_* tools need no Ghidra instance
# and work against any Ghidra version - nothing here touches the REST API.
#
# Shelling out is an elevation of privilege for the bridge (it normally only
# speaks HTTP to Ghidra), so the integration is opt-in:
#
#   * the GHYDRA_KUNA environment variable (1/true/yes/on), or
#   * "kuna": {"enabled": true} in ~/.ghydra/config.json
#
# The config file wins when both are present. The config file also carries
# "kuna": {"path": ...} to point at a specific binary.

KUNA_ENV_ENABLED = "GHYDRA_KUNA"
KUNA_ENV_PATH = "GHYDRA_KUNA_PATH"
KUNA_CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".ghydra")
KUNA_CONFIG_FILE = os.path.join(KUNA_CONFIG_DIR, "config.json")
KUNA_WORK_DIR = os.path.join(KUNA_CONFIG_DIR, "kuna")

# Kuna loads and analyses the whole image on every invocation, so a large
# binary costs seconds per call. The default timeout matches the bridge's own
# read timeout; GHYDRA_KUNA_TIMEOUT lowers it for callers that would rather
# fail fast than wait.
KUNA_DEFAULT_TIMEOUT = int(os.environ.get("GHYDRA_KUNA_TIMEOUT", str(DEFAULT_TIMEOUT)))

# Refuse to pull an unbounded answer into the agent's context. 8 MiB is well
# above a full function listing and well below the payload that stalls an
# MCP client.
KUNA_MAX_OUTPUT = 8 * 1024 * 1024

# The machine-readable reasons a Kuna call can fail. The CLI carries the same
# list, so an agent sees one taxonomy whichever side it drives.
KUNA_ERROR_CODES = (
    "KUNA_ERROR",         # the generic fallback
    "KUNA_DISABLED",      # the opt-in did not reach this process
    "KUNA_MISSING",       # the kuna binary is not installed
    "KUNA_TIMEOUT",       # kuna ran past its timeout
    "KUNA_LAUNCH",        # kuna could not be started at all
    "KUNA_FAILED",        # kuna ran and failed
    "KUNA_NO_JSON",       # kuna printed something that is not JSON
    "KUNA_TOO_LARGE",     # the answer is above the output cap
    "KUNA_NO_FILE",       # a file the call named does not exist
    "KUNA_IO",            # reading or writing a file failed
    "KUNA_NO_DIR",        # the export directory does not exist
    "KUNA_NO_INDEX",      # the export has no index yet
    "KUNA_BAD_ARTIFACT",  # the artifact name is not one of the four
    "KUNA_NO_FUNCTION",   # the function is not in the export index
)

# Export jobs started by kuna_export_start, keyed by job id. The registry
# lives in the bridge process: a job started by one bridge is invisible to
# another.
_kuna_jobs: Dict[str, dict] = {}
_kuna_jobs_lock = Lock()


# Long-running bridge tasks (I7), keyed by task id. The same shape the Kuna
# job registry has, generalized to any blocking call the agent should not
# have to sit through: functions_batch_decompile and headless_start today.
#
# The registry survives in this bridge process only — a task handle from a
# previous bridge is not addressable, exactly like the Kuna jobs. Cancelling
# marks the task and frees the caller: the batch request already sent is not
# interrupted server-side, and a headless run keeps running on purpose (it
# outlives the call that started it). What cancel stops is the waiting.
_bg_tasks: Dict[str, dict] = {}
_bg_tasks_lock = Lock()
_bg_task_counter = 0


def _task_new(kind: str, label: str) -> dict:
    """Register a working task and return its record."""
    global _bg_task_counter
    with _bg_tasks_lock:
        _bg_task_counter += 1
        task_id = f"T-{_bg_task_counter:04d}"
        record = {
            "id": task_id,
            "kind": kind,
            "label": label,
            "status": "working",
            "cancel_requested": False,
            "created": time.time(),
            "started": time.time(),
            "finished": None,
            "result": None,
            "error": None,
        }
        _bg_tasks[task_id] = record
        return record


def _task_view(record: dict) -> dict:
    """The task as the agent sees it: the bookkeeping, never the lock."""
    elapsed = (record["finished"] or time.time()) - record["started"]
    view = {
        "id": record["id"],
        "kind": record["kind"],
        "label": record["label"],
        "status": record["status"],
        "elapsed_seconds": round(elapsed, 1),
    }
    if record["status"] in ("completed", "failed"):
        view["result"] = record["result"]
        view["error"] = record["error"]
    if record["cancel_requested"] and record["status"] == "working":
        view["note"] = "cancel requested; the task will discard its result"
    return view


def _task_finish(record: dict, status: str, result=None, error=None) -> None:
    with _bg_tasks_lock:
        record["status"] = status
        record["finished"] = time.time()
        record["result"] = result
        record["error"] = error


def _task_run(record: dict, body, result_of) -> None:
    """Run a blocking body in this thread and file the outcome.

    The body is a zero-argument callable; result_of turns whatever it returns
    into the task result. A cancel requested while the body runs discards the
    outcome — the caller asked to stop waiting, so the answer would land on
    nobody.
    """
    try:
        outcome = body()
        with _bg_tasks_lock:
            cancelled = record["cancel_requested"]
        if cancelled:
            _task_finish(record, "cancelled")
            return
        result = result_of(outcome)
        if isinstance(result, dict) and result.get("success") is False:
            _task_finish(record, "failed", result=result,
                         error=(result.get("error") or {}).get("code"))
        else:
            _task_finish(record, "completed", result=result)
    except Exception as exc:  # the worker thread must never raise
        with _bg_tasks_lock:
            cancelled = record["cancel_requested"]
        if cancelled:
            _task_finish(record, "cancelled")
        else:
            _task_finish(record, "failed",
                         error=f"{type(exc).__name__}: {exc}")


def _task_spawn(kind: str, label: str, body, result_of) -> dict:
    """Register a task, start its worker thread, and return the handle view."""
    record = _task_new(kind, label)
    thread = threading.Thread(
        target=_task_run, args=(record, body, result_of), daemon=True)
    thread.start()
    return {
        "success": True,
        "result": {
            "task": _task_view(record),
            "note": "running in the background; poll tasks_get(task_id) "
                    "until status is completed/failed/cancelled. Cancelling "
                    "stops the waiting, not the server-side work.",
        },
    }


def _kuna_config() -> dict:
    """Read the "kuna" section of ~/.ghydra/config.json.

    Never raises: a missing or malformed config simply means "not configured".
    """
    try:
        with open(KUNA_CONFIG_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    section = data.get("kuna")
    return section if isinstance(section, dict) else {}


def _kuna_truthy(value: Any) -> bool:
    """Interpret an opt-in value coming from the environment or the config."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "enabled")
    return False


def _kuna_enabled() -> bool:
    """Is the Kuna integration enabled? The config file wins over the env var.

    A config file that carries no "enabled" value (or a null one) leaves the
    decision to GHYDRA_KUNA; an explicit true or false in the file wins.
    """
    config = _kuna_config()
    if config.get("enabled") is not None:
        return _kuna_truthy(config["enabled"])
    return _kuna_truthy(os.environ.get(KUNA_ENV_ENABLED))


def _kuna_candidates() -> List[str]:
    """Where the kuna binary may live, most specific first.

    A configured path wins, then whatever is on PATH, and finally the
    Scoop install locations - those only exist on Windows, so they are
    skipped elsewhere.
    """
    candidates: List[str] = []
    configured = _kuna_config().get("path") or os.environ.get(KUNA_ENV_PATH)
    if configured:
        candidates.append(os.path.expanduser(str(configured)))
    found = shutil.which("kuna")
    if found:
        candidates.append(found)
    if os.name == "nt":
        home = os.path.expanduser("~")
        candidates.append(os.path.join(home, "scoop", "shims", "kuna.exe"))
        candidates.append(os.path.join(home, "scoop", "apps", "kuna", "current", "kuna.exe"))
    return candidates


def _kuna_binary() -> Optional[str]:
    """Resolve the kuna executable, or None when it is not installed."""
    for candidate in _kuna_candidates():
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def _kuna_error(message: str, code: str = "KUNA_ERROR") -> dict:
    """Build the bridge's error envelope for a Kuna failure."""
    return {"success": False, "error": {"code": code, "message": message}}


def _kuna_guard() -> Optional[dict]:
    """Return an error envelope when the integration is off, else None."""
    if _kuna_enabled():
        return None
    return _kuna_error(
        "the Kuna integration is disabled. Enable it with the GHYDRA_KUNA=1 "
        "environment variable, or by adding 'kuna': {'enabled': true} to "
        f"{KUNA_CONFIG_FILE}",
        code="KUNA_DISABLED",
    )


def _kuna_target(binary_path: str) -> Union[str, dict]:
    """Validate a binary path.

    Returns the absolute path, or an error envelope when the path is empty
    or names no file.
    """
    if not binary_path:
        return _kuna_error("binary_path is required", code="KUNA_NO_FILE")
    path = os.path.abspath(os.path.expanduser(binary_path))
    if not os.path.isfile(path):
        return _kuna_error(f"no such file: {binary_path}", code="KUNA_NO_FILE")
    return path


def _kuna_run(args: List[str], timeout: Optional[int] = None) -> dict:
    """Run the kuna binary with args.

    Returns {"code": int, "stdout": str, "stderr": str}. A missing binary is
    reported as 127 and a timeout as 124, the conventional shell codes, and
    "error_code" carries the matching machine-readable reason.
    """
    executable = _kuna_binary()
    if not executable:
        return {"code": 127, "stdout": "", "stderr": "the kuna binary was not found",
                "error_code": "KUNA_MISSING"}
    limit = timeout if timeout is not None else KUNA_DEFAULT_TIMEOUT
    try:
        completed = subprocess.run(
            [executable, *args],
            capture_output=True,
            text=True,
            # Kuna writes UTF-8. Decoding with the locale instead would mangle
            # the output on a system with no UTF-8 locale set (LANG=C, and a
            # NixOS box with the locale left unset).
            encoding="utf-8",
            errors="replace",
            timeout=limit,
        )
    except subprocess.TimeoutExpired:
        return {"code": 124, "stdout": "", "stderr": f"kuna timed out after {limit}s",
                "error_code": "KUNA_TIMEOUT"}
    except OSError as exc:
        return {"code": 126, "stdout": "", "stderr": f"could not launch kuna: {exc}",
                "error_code": "KUNA_LAUNCH"}
    return {
        "code": completed.returncode,
        "stdout": completed.stdout or "",
        "stderr": completed.stderr or "",
    }


def _kuna_json(args: List[str], timeout: Optional[int] = None) -> dict:
    """Run kuna and parse its JSON output.

    Returns the bridge envelope: {"success": True, "result": <parsed>} or
    {"success": False, "error": {...}}. The error carries one of the
    KUNA_ERROR_CODES, so an agent can branch on the reason.
    """
    command = " ".join(args[:1])
    outcome = _kuna_run(args, timeout=timeout)
    stdout = outcome["stdout"].strip()
    parsed: Any = None
    if stdout:
        try:
            parsed = json.loads(stdout)
        except ValueError:
            parsed = None

    if outcome["code"] != 0:
        detail = outcome["stderr"].strip() or stdout or "no output"
        if isinstance(parsed, dict) and parsed.get("error"):
            detail = str(parsed["error"])
        return _kuna_error(
            f"kuna {command} failed (exit {outcome['code']}): {detail}",
            code=outcome.get("error_code", "KUNA_FAILED"),
        )

    if parsed is None:
        return _kuna_error(f"kuna {command} did not return JSON", code="KUNA_NO_JSON")

    if len(stdout) > KUNA_MAX_OUTPUT:
        return _kuna_error(
            f"kuna {command} returned {len(stdout)} bytes of JSON, above the "
            f"{KUNA_MAX_OUTPUT} byte cap; narrow the request",
            code="KUNA_TOO_LARGE",
        )

    if isinstance(parsed, dict) and parsed.get("error"):
        return _kuna_error(f"kuna {command}: {parsed['error']}", code="KUNA_FAILED")

    return {"success": True, "result": parsed}


def _kuna_work_dir(binary: str) -> str:
    """Where the export of a binary lives.

    Keyed by path and mtime, so a rebuilt binary gets a fresh directory while
    a re-analysis of the same file reuses it.
    """
    try:
        mtime = os.path.getmtime(binary)
    except OSError:
        mtime = 0.0
    digest = hashlib.sha256(f"{binary}|{mtime}".encode("utf-8")).hexdigest()[:12]
    return os.path.join(KUNA_WORK_DIR, digest)


def _kuna_job_view(job: dict) -> dict:
    """The public view of an export job, with live progress when present."""
    view = {
        "id": job["id"],
        "binary": job["binary"],
        "dir": job["dir"],
        "status": job["status"],
        "started_at": job["started_at"],
        "finished_at": job.get("finished_at"),
        "returncode": job.get("returncode"),
        "error": job.get("error"),
        "reused": bool(job.get("reused")),
    }
    if job.get("functions") is not None:
        view["functions"] = job["functions"]
        view["failed"] = job.get("failed", 0)
    streaming = os.path.join(job["dir"], ".streaming")
    if os.path.isfile(streaming):
        try:
            with open(streaming, "r", encoding="utf-8") as handle:
                view["streaming"] = json.load(handle)
        except (OSError, ValueError):
            view["streaming"] = None
    return view


def _kuna_index_records(work_dir: str) -> List[dict]:
    """Read index.jsonl from an export directory.

    Only newline-terminated records are read: an unfinished last record is
    deferred until the next read, because a streamed export appends a record
    only after that function's C block is complete.
    """
    path = os.path.join(work_dir, "index.jsonl")
    if not os.path.isfile(path):
        return []
    records: List[dict] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not line.endswith("\n"):
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict):
                    records.append(record)
    except OSError:
        return []
    return records


def _kuna_export_file(work_dir: str, suffix: str) -> Optional[str]:
    """Find the single export artifact with the given suffix."""
    try:
        entries = sorted(os.listdir(work_dir))
    except OSError:
        return None
    for entry in entries:
        if entry.endswith(suffix) and os.path.isfile(os.path.join(work_dir, entry)):
            return os.path.join(work_dir, entry)
    return None


def _kuna_find_record(records: List[dict], function: str) -> Optional[dict]:
    """The index record of a function, by name.

    The exact name wins; a case-insensitive match is the fallback, because a
    decompiler's names differ in case between runs more often than one would
    like.
    """
    for candidate in records:
        if candidate.get("name") == function:
            return candidate
    lowered = str(function).lower()
    for candidate in records:
        if str(candidate.get("name", "")).lower() == lowered:
            return candidate
    return None


def _kuna_extract_c(work_dir: str, record: dict, max_bytes: int) -> Optional[str]:
    """Slice one function's C block out of the exported .c file."""
    path = _kuna_export_file(work_dir, ".c")
    if not path:
        return None
    offset = record.get("c_offset")
    length = record.get("c_len")
    if not isinstance(offset, int) or not isinstance(length, int):
        return None
    try:
        with open(path, "rb") as handle:
            handle.seek(offset)
            blob = handle.read(length)
    except OSError:
        return None
    text = blob.decode("utf-8", errors="replace")
    if max_bytes and len(text) > max_bytes:
        text = text[:max_bytes] + f"\n... truncated at {max_bytes} bytes"
    return text


def _kuna_extract_asm(work_dir: str, name: str, max_bytes: int) -> Optional[str]:
    """Slice one function's disassembly out of the exported .asm file.

    The file is streamed: a function block runs from its label line to the
    next label, and labels sit at column zero while instructions are
    indented.
    """
    path = _kuna_export_file(work_dir, ".asm")
    if not path:
        return None
    label = f"{name}:"
    block: List[str] = []
    inside = False
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not inside:
                    if line.startswith(label):
                        inside = True
                        block.append(line)
                    continue
                if line and not line[0].isspace() and not line.startswith(";"):
                    break
                block.append(line)
    except OSError:
        return None
    if not inside:
        return None
    text = "".join(block)
    if max_bytes and len(text) > max_bytes:
        text = text[:max_bytes] + f"\n... truncated at {max_bytes} bytes"
    return text


# The sidecar the bridge and the CLI write next to an export. The digest is a
# hash, not a reversible pointer, so without it an export cannot say which
# binary it came from - and the listing of exports needs that.
KUNA_EXPORT_META = ".ghydra.json"

# An export directory is named after a 12 hex character digest.
KUNA_DIGEST_RE = re.compile(r"^[0-9a-f]{12}$")


def _kuna_export_meta_path(directory: str) -> str:
    """Where the sidecar of an export lives."""
    return os.path.join(directory, KUNA_EXPORT_META)


def _kuna_write_export_meta(directory: str, binary: str, **extra: Any) -> None:
    """Record which binary an export came from.

    Best effort: the export is already on disk and perfectly usable without
    the sidecar, so a failure here must not fail the export.
    """
    payload: Dict[str, Any] = {
        "binary": os.path.abspath(binary),
        "created": time.time(),
    }
    # The mtime is the other half of the provenance: the digest is keyed by
    # the path and the mtime, so a binary rebuilt at the same path is a
    # different binary and an export of the old one must not be reused.
    try:
        payload["mtime"] = os.path.getmtime(os.path.abspath(binary))
    except OSError:
        pass
    payload.update(extra)
    try:
        with open(_kuna_export_meta_path(directory), "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
    except OSError:
        pass


def _kuna_read_export_meta(directory: str) -> Dict[str, Any]:
    """The sidecar of an export, or an empty dict when there is none."""
    try:
        with open(_kuna_export_meta_path(directory), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _kuna_readme_binary(directory: str) -> Optional[str]:
    """The binary an export came from, read from Kuna's own report.

    The sidecar is the primary source, but an export made before the
    sidecar existed still names its binary in the report Kuna writes.
    """
    path = os.path.join(directory, "README.md")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = re.match(r"\|\s*Path\s*\|\s*`(.+?)`\s*\|", line)
                if match:
                    raw = match.group(1).strip()
                    # Kuna writes the Win32 extended-length prefix.
                    if raw.startswith("\\\\?\\"):
                        raw = raw[4:]
                    return raw
    except OSError:
        return None
    return None


def _kuna_export_binary(directory: str) -> Optional[str]:
    """Which binary an export came from, by sidecar or by report."""
    meta_binary = _kuna_read_export_meta(directory).get("binary")
    if meta_binary:
        return meta_binary
    return _kuna_readme_binary(directory)


def _kuna_export_state(directory: str) -> Optional[dict]:
    """The state of an export directory, or None when it holds no export.

    An export is complete when it has an index and is not still streaming: a
    streamed export appends a record only after that function's C block is
    done, so an index without the streaming marker is a finished one.
    """
    if not os.path.isdir(directory):
        return None
    if os.path.isfile(os.path.join(directory, ".streaming")):
        return None
    records = _kuna_index_records(directory)
    if not records:
        return None
    meta = _kuna_read_export_meta(directory)
    return {
        "dir": directory,
        "functions": len(records),
        "failed": len([record for record in records if record.get("error")]),
        "binary": meta.get("binary") or _kuna_readme_binary(directory),
        "created": meta.get("created"),
        # Whether the export was made with a filter: a subset export holds
        # only the functions it was asked for, so it is not a full export of
        # the binary.
        "filtered": bool(meta.get("functions")),
        "names": {record.get("name") for record in records},
    }


def _kuna_export_covers(state: dict, functions: Optional[str]) -> bool:
    """Does this export already hold everything the caller asked for?

    A full export covers every request. A subset export covers a request for
    one of its own functions, and nothing else - and an unfiltered request
    needs an export that was itself unfiltered, or the whole binary is
    analysed again.
    """
    wanted = {name.strip() for name in (functions or "").split(",") if name.strip()}
    if not wanted:
        return not state.get("filtered")
    return wanted.issubset(state.get("names") or set())


def _kuna_list_exports() -> List[dict]:
    """Every export on this machine, newest first.

    The listing is read from disk, so it survives a restart and is the same
    list the MCP resources expose.
    """
    exports: List[dict] = []
    try:
        entries = sorted(os.listdir(KUNA_WORK_DIR))
    except OSError:
        return []
    for entry in entries:
        directory = os.path.join(KUNA_WORK_DIR, entry)
        if not os.path.isdir(directory):
            continue
        records = _kuna_index_records(directory)
        meta = _kuna_read_export_meta(directory)
        exports.append({
            "digest": entry,
            "dir": directory,
            "binary": meta.get("binary") or _kuna_readme_binary(directory),
            "functions": len(records),
            "failed": len([record for record in records if record.get("error")]),
            "created": meta.get("created"),
            "streaming": os.path.isfile(os.path.join(directory, ".streaming")),
        })
    exports.sort(key=lambda item: item.get("created") or 0, reverse=True)
    return exports


def _kuna_resolve_export_dir(reference: str) -> str:
    """Turn an export reference into a directory.

    A bare digest - the 12 hex characters an export is named after - resolves
    inside the work directory; anything else is a path.
    """
    candidate = str(reference or "").strip()
    if not candidate:
        raise ValueError("an export directory or digest is required")
    if KUNA_DIGEST_RE.match(candidate):
        return os.path.join(KUNA_WORK_DIR, candidate)
    return os.path.abspath(os.path.expanduser(candidate))


instructions = """
GhydraMCP allows interacting with multiple Ghidra SRE instances. Ghidra SRE is a tool for reverse engineering and analyzing binaries, e.g. malware.

First, run `instances_list()` to see all available Ghidra instances (automatically discovers instances on the default host).
Then use `instances_use(port)` to set your working instance.

Note: Use `instances_discover(host)` only if you need to scan a different host.

The API is organized into namespaces for different types of operations:
- instances_* : For managing Ghidra instances
- functions_* : For working with functions
- data_* : For working with data items
- structs_* : For creating and managing struct data types
- scalars_* : For searching scalar (constant) values in instructions
- memory_* : For memory access
- xrefs_* : For cross-references
- analysis_* : For program analysis
- classes_* : For listing classes and namespaces
- symbols_* : For symbols, imports, and exports
- segments_* : For memory segments/blocks
- namespaces_* : For namespace hierarchy
- variables_* : For global and local variables
- datatypes_* : For data type management
"""

class _BridgeFastMCP(FastMCP):
    """FastMCP with plain-text tool output (no redundant {"result": str} wrapper)."""

    def add_tool(self, fn, *args, structured_output=None, **kwargs):
        if structured_output is None:
            structured_output = False
        return super().add_tool(
            fn, *args, structured_output=structured_output, **kwargs
        )


mcp = _BridgeFastMCP("GhydraMCP", instructions=instructions)

# Backward-compatible host env resolution:
# - GHIDRA_HYDRA_HOST: current preferred variable
# - GHIDRA_HOST: legacy/common variable used in older setups
ghidra_host = (
    os.environ.get("GHIDRA_HYDRA_HOST")
    or os.environ.get("GHIDRA_HOST")
    or DEFAULT_GHIDRA_HOST
)

# Helper function to get the current instance or validate a specific port
def _get_instance_port(port: int | None = None) -> int:
    """Internal helper to get the current instance port or validate a specific port"""
    port = port or current_instance_port
    # Validate that the instance exists and is active
    if port not in active_instances:
        # Try to register it if not found
        register_instance(port)
        if port not in active_instances:
            raise ValueError(f"No active Ghidra instance on port {port}")
    return port

# The rest of the utility functions (HTTP helpers, etc.) remain the same...
def get_instance_url(port: int) -> str:
    """Get URL for a Ghidra instance by port"""
    with instances_lock:
        if port in active_instances:
            return active_instances[port]["url"]

        if 8192 <= port <= 65535:
            register_instance(port)
            if port in active_instances:
                return active_instances[port]["url"]

        return f"http://{ghidra_host}:{port}"

def validate_origin(headers: dict) -> bool:
    """Validate request origin against allowed origins"""
    origin = headers.get("Origin")
    if not origin:
        # No origin header - allow (browser same-origin policy applies)
        return True

    # Parse origin to get scheme+hostname
    try:
        parsed = urlparse(origin)
        origin_base = f"{parsed.scheme}://{parsed.hostname}"
        if parsed.port:
            origin_base += f":{parsed.port}"
    except (ValueError, AttributeError):
        return False

    return origin_base in ALLOWED_ORIGINS


def _extract_requested_decompile_timeout(params: dict | None = None) -> int:
    """Get requested decompile timeout from params with safe defaults."""
    requested_timeout = None
    if isinstance(params, dict):
        requested_timeout = params.get("timeout")
    try:
        return int(requested_timeout) if requested_timeout is not None else DEFAULT_DECOMPILATION_TIMEOUT
    except (TypeError, ValueError):
        return DEFAULT_DECOMPILATION_TIMEOUT


def _extract_batch_transport_timeout(json_data: dict | None = None) -> int:
    """The transport deadline a batch of decompilations needs.

    A batch is processed one target after the other, and each target may take
    the whole timeout, so the deadline has to cover the batch and not one
    function. The timeout of a batch travels in the body and not in the query,
    so the query alone cannot say how long the server may take - reading the
    body is what makes the deadline right.
    """
    if not isinstance(json_data, dict):
        return 0
    targets = json_data.get("targets")
    if not isinstance(targets, (list, tuple)) or not targets:
        return 0
    try:
        per_target = int(json_data.get("timeout", DEFAULT_DECOMPILATION_TIMEOUT))
    except (TypeError, ValueError):
        per_target = DEFAULT_DECOMPILATION_TIMEOUT
    # The server refuses a batch longer than this, so the deadline is sized
    # for the batch it will actually accept.
    return per_target * min(len(targets), MAX_BATCH_TARGETS) + 30

def _connection_never_established(exc: BaseException) -> bool:
    """Was the connection refused before any request byte was sent?

    "Failed to establish a new connection" is the one transport failure that is
    always safe to repeat: the request never reached the server, so repeating it
    cannot make a state-changing call happen twice. A reset *mid-flight* is not
    this: there the request may already have been acted on.
    """
    seen = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        text = f"{type(current).__name__}: {current}"
        lowered = text.lower()
        if "newconnectionerror" in lowered:
            return True
        if "failed to establish a new connection" in lowered:
            return True
        if "connection refused" in lowered or "actively refused" in lowered:
            return True
        current = current.__cause__ or current.__context__
    return False


def _request_with_connection_retry(method: str, url: str, attempts: int = 3,
                                   **kwargs):
    """Do the request, retrying only when nothing was ever sent.

    This machine resets or refuses a loopback connection every now and then
    (measured at ~7% of them). A refusal before the connection exists leaves the
    server untouched, so the retry is safe for every method - including POST,
    which is not otherwise retried.
    """
    last: BaseException | None = None
    for attempt in range(attempts):
        try:
            return _http_session().request(method, url, **kwargs)
        except requests.exceptions.ConnectionError as exc:
            if not _connection_never_established(exc) or attempt == attempts - 1:
                raise
            last = exc
            time.sleep(0.05 * (2 ** attempt))
    if last is not None:
        raise last
    raise RuntimeError("unreachable")


def _auth_token() -> str | None:
    """The bearer token the plugin expects, or None when the API is open.

    The plugin only asks for a token when it was started with one
    (``GHYDRA_AUTH_TOKEN`` or ``-Dghidra.mcp.auth.token``); with no token the
    API stays as open as it was before, and the bridge sends no header at all.
    The variable is read on every request, so the value the environment carries
    right now is the one that is used, and it never reaches a log or an answer.
    """
    token = os.environ.get("GHYDRA_AUTH_TOKEN")
    return token if token else None


def _auth_headers() -> dict:
    """The Authorization header the plugin expects, or no header at all.

    The plugin only asks for a token when it was started with one; with no
    token the API stays open, and an empty bearer token would only make that
    open server answer 401. The token is read on every request, and it never
    reaches a log, an error message or an answer.
    """
    token = _auth_token()
    return {"Authorization": f"Bearer {token}"} if token else {}


def _make_request(method: str, port: int, endpoint: str, params: dict | None = None, 
                 json_data: dict | None = None, data: str | None = None, 
                 headers: dict | None = None) -> dict:
    """Internal helper to make HTTP requests and handle common errors."""
    url = f"{get_instance_url(port)}/{endpoint}"
    
    # Set up headers according to HATEOAS API expected format
    request_headers = {
        'Accept': 'application/json',
        'X-Request-ID': f"mcp-bridge-{int(time.time() * 1000)}"
    }
    
    if headers:
        request_headers.update(headers)

    # Optional bearer-token auth: the plugin only enforces it when it was
    # started with a token. The token is read here and is never logged.
    token = _auth_token()
    if token:
        request_headers['Authorization'] = f"Bearer {token}"

    request_timeout = DEFAULT_TIMEOUT
    if "decompile" in endpoint:
        requested_timeout = _extract_requested_decompile_timeout(params)
        # Keep transport timeout above decompiler timeout to avoid premature client-side cutoffs.
        request_timeout = max(DEFAULT_TIMEOUT, requested_timeout + 30)
        # A batch runs its targets one after the other, so the deadline has to
        # cover the whole batch: otherwise the bridge answers REQUEST_TIMEOUT
        # while the server is still decompiling the targets that are left.
        request_timeout = max(request_timeout, _extract_batch_transport_timeout(json_data))

    is_state_changing = method.upper() in ["POST", "PUT", "PATCH", "DELETE"]
    if is_state_changing:
        check_headers = json_data.get("headers", {}) if isinstance(
            json_data, dict) else (headers or {})
        if not validate_origin(check_headers):
            return {
                "success": False,
                "error": {
                    "code": "ORIGIN_NOT_ALLOWED",
                    "message": "Origin not allowed for state-changing request"
                },
                "status_code": 403,
                "timestamp": int(time.time() * 1000)
            }
        if json_data is not None:
            request_headers['Content-Type'] = 'application/json'
        elif data is not None:
            request_headers['Content-Type'] = 'text/plain'

    try:
        response = _request_with_connection_retry(
            method,
            url,
            params=params,
            json=json_data,
            data=data,
            headers=request_headers,
            timeout=request_timeout
        )

        # Successful empty-body responses (204 No Content from DELETE) are real
        # successes, not "non-JSON response" errors. Test the raw bytes: decoding
        # the body to str here would decode it a second time before .json().
        if response.ok and (not response.content or not response.content.strip()):
            return {
                "success": True,
                "status_code": response.status_code,
                "timestamp": int(time.time() * 1000)
            }

        if response.status_code == 401:
            # The plugin's optional bearer auth refused the request. The answer
            # says what to do about it; the token itself never appears in it.
            return {
                "success": False,
                "error": {
                    "code": "AUTH_TOKEN_REQUIRED",
                    "message": (
                        "The Ghidra plugin requires a bearer token. Set "
                        "GHYDRA_AUTH_TOKEN for this bridge to the same value the "
                        "plugin was started with (GHYDRA_AUTH_TOKEN or "
                        "-Dghidra.mcp.auth.token)."
                    )
                },
                "status_code": 401,
                "timestamp": int(time.time() * 1000)
            }

        try:
            parsed_json = response.json()

            # Add timestamp if not present
            if isinstance(parsed_json, dict) and "timestamp" not in parsed_json:
                parsed_json["timestamp"] = int(time.time() * 1000)
                
            # Check for HATEOAS compliant error response format and reformat if needed
            if not response.ok and isinstance(parsed_json, dict) and "success" in parsed_json and not parsed_json["success"]:
                # Check if error is in the expected HATEOAS format
                if "error" in parsed_json and not isinstance(parsed_json["error"], dict):
                    # Convert string error to the proper format
                    error_message = parsed_json["error"]
                    parsed_json["error"] = {
                        "code": f"HTTP_{response.status_code}",
                        "message": error_message
                    }
            
            return parsed_json
            
        except ValueError:
            if response.ok:
                return {
                    "success": False,
                    "error": {
                        "code": "NON_JSON_RESPONSE",
                        "message": "Received non-JSON success response from Ghidra plugin"
                    },
                    "status_code": response.status_code,
                    "response_text": response.text[:500],
                    "timestamp": int(time.time() * 1000)
                }
            else:
                return {
                    "success": False,
                    "error": {
                        "code": f"HTTP_{response.status_code}",
                        "message": f"Non-JSON error response: {response.text[:100]}..."
                    },
                    "status_code": response.status_code,
                    "response_text": response.text[:500],
                    "timestamp": int(time.time() * 1000)
                }

    except requests.exceptions.Timeout:
        timeout_message = f"Request to {endpoint} timed out after {request_timeout}s."
        if "decompile" in endpoint:
            requested_timeout = _extract_requested_decompile_timeout(params)
            suggested_timeout = max(requested_timeout * 2, DEFAULT_DECOMPILATION_TIMEOUT)
            timeout_message += (
                f" Decompilation can take longer for large functions; retry with a higher timeout "
                f"(for example timeout={suggested_timeout}) and/or increase GHIDRA_TIMEOUT."
            )
        return {
            "success": False,
            "error": {
                "code": "REQUEST_TIMEOUT",
                "message": timeout_message
            },
            "status_code": 408,
            "timestamp": int(time.time() * 1000)
        }
    except requests.exceptions.ConnectionError:
        return {
            "success": False,
            "error": {
                "code": "CONNECTION_ERROR",
                "message": f"Failed to connect to Ghidra instance at {url}"
            },
            "status_code": 503,
            "timestamp": int(time.time() * 1000)
        }
    except Exception as e:
        return {
            "success": False,
            "error": {
                "code": "UNEXPECTED_ERROR",
                "message": f"An unexpected error occurred: {str(e)}"
            },
            "exception": e.__class__.__name__,
            "timestamp": int(time.time() * 1000)
        }

# >>> generated from ghydra/core/digest.py (945a74f28ae18371) — edit the core, then run scripts/gen_core.py
_CORE_VOLATILE_KEYS = ('id', 'timestamp', 'instance', '_links', 'api_links')

def _core_canonical(value):
    """The text a digest is taken over: sorted keys, no separator noise."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), default=str)

def _core_digest(value):
    """The SHA-256 of the canonical form of a value."""
    return hashlib.sha256(_core_canonical(value).encode('utf-8')).hexdigest()

def _core_stable_result(value, volatile=_CORE_VOLATILE_KEYS):
    """The part of an answer that two identical calls share.

    A dict loses the volatile keys; anything else is returned as it is. The
    list of volatile keys is a parameter so a caller can widen it, never so it
    can silently narrow it in one place and not the other.
    """
    if isinstance(value, dict):
        payload = value.get('result', value)
        if isinstance(payload, dict):
            dropped = set(volatile)
            return {key: item for key, item in payload.items() if key not in dropped}
        return payload
    return value
# <<< end generated from ghydra/core/digest.py


# >>> generated from ghydra/core/runbook.py (33df1f2b71fa9252) — edit the core, then run scripts/gen_core.py
_CORE_RUNBOOK_METHODS = ('GET', 'POST', 'PATCH', 'PUT', 'DELETE')

class _CoreBadSteps(ValueError):
    """The document is not a usable list of steps."""

class _CoreBadEntry(ValueError):
    """One step is not something the runbook could call."""

def _core_validate_steps(data):
    """The steps of a parsed document, validated and normalised.

    Args:
        data: The parsed JSON — a list of steps or ``{"steps": [...]}``.

    Returns:
        list[dict]: One dict per step, with endpoint, method, params, payload.

    Raises:
        BadSteps: when the document holds no usable list.
        BadEntry: when a step is not an object, has no endpoint or a bad method.
    """
    items = data.get('steps') if isinstance(data, dict) else data
    if not isinstance(items, list) or not items:
        raise _CoreBadSteps("expected a non-empty list of steps or {'steps': [...]}")
    steps: List[Dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise _CoreBadEntry(f'step #{index + 1} is not an object')
        endpoint = item.get('endpoint')
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise _CoreBadEntry(f"step #{index + 1}: 'endpoint' is required")
        method = str(item.get('method') or 'GET').upper()
        if method not in _CORE_RUNBOOK_METHODS:
            raise _CoreBadEntry(f'step #{index + 1}: unknown method {method!r}')
        steps.append({'endpoint': endpoint.strip(), 'method': method, 'params': item.get('params') or None, 'payload': item.get('payload') or None})
    return steps
# <<< end generated from ghydra/core/runbook.py


# >>> generated from ghydra/core/hints.py (f86a5a58967f95b1) — edit the core, then run scripts/gen_core.py
_CORE_HINT_PATTERNS = {'source': '\\b(?:de|from|entrada|enters?|input)\\s+[`\\"\']?([A-Za-z_][\\w.]*)', 'sink': '\\b(?:para|to|ate|até|into|sink|reach(?:es)?|alcanc[ae]|alcança|chega(?:r)?)\\s+[`\\"\']?([A-Za-z_][\\w.]*)', 'address': '\\b(0x[0-9A-Fa-f]+)\\b', 'function': '\\b(?:funcao|função|function)\\s+[`\\"\']?([A-Za-z_]\\w*)'}

def _core_parse_goal(goal):
    """The hints a goal carries, keyed by kind.

    Args:
        goal: The objective, as the user wrote it (any language in the patterns).

    Returns:
        dict: The hints that matched; empty when the goal names none of them.
    """
    text = str(goal or '')
    hints: Dict[str, str] = {}
    for key, pattern in _CORE_HINT_PATTERNS.items():
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            hints[key] = match.group(1)
    return hints
# <<< end generated from ghydra/core/hints.py


# >>> generated from ghydra/core/cache.py (9e480acbded364a4) — edit the core, then run scripts/gen_core.py
_CORE_CACHE_VERSION = 1

_CORE_CACHE_IDENTITY_FIELDS = ('programId', 'path', 'executablePath', 'language', 'languageId', 'imageBase', 'creationDate')

_CORE_CACHE_STATISTIC_FIELDS = ('functionCount', 'symbolCount', 'memoryBlockCount')

_CORE_CACHE_FINGERPRINT_FIELDS = (('name', ('name',)), ('executable_path', ('path', 'executablePath')), ('image_base', ('imageBase',)), ('language', ('language', 'languageId')), ('compiler', ('compiler', 'compilerSpecId')))

def _core_cache_fingerprint(program):
    """The facts that tell one program from another, out of a `/program` payload.

    Args:
        program: The ``result`` of ``/program`` (any shape; a non-dict is "no
            fingerprint", which the caller reports rather than guesses).

    Returns:
        dict: The fingerprint, with the names the callers read: ``name``,
              ``executable_path``, ``image_base``, ``language`` and
              ``compiler``. A fact the payload does not carry is absent.
    """
    if not isinstance(program, dict):
        return {}
    fingerprint: Dict[str, Any] = {}
    for name, sources in _CORE_CACHE_FINGERPRINT_FIELDS:
        for source in sources:
            value = program.get(source)
            if value is not None:
                fingerprint[name] = value
                break
    return fingerprint

def _core_cache_identity(program):
    """The identity of a program, from the payload of ``/program``.

    Args:
        program: The ``result`` of ``/program`` (any shape; a non-dict is "no
            identity", which the caller reports rather than keys on).

    Returns:
        dict: The identifying fields that were present, plus the statistics.
              Empty when the program cannot be identified.
    """
    if not isinstance(program, dict):
        return {}
    identity = {key: program[key] for key in _CORE_CACHE_IDENTITY_FIELDS if program.get(key) is not None}
    statistics = program.get('statistics')
    if isinstance(statistics, dict):
        identity['statistics'] = {key: statistics[key] for key in _CORE_CACHE_STATISTIC_FIELDS if statistics.get(key) is not None}
    return identity

def _core_cache_key(identity, kind, request):
    """The key of one answer: the version, the kind, the program and the question.

    Every part is load-bearing: the version lets a change to the format retire
    the old entries, the kind keeps two sorts of answer apart, the program keeps
    two binaries apart, and the request keeps two questions apart.
    """
    return _core_digest({'version': _CORE_CACHE_VERSION, 'kind': kind, 'program': identity, 'request': request})
# <<< end generated from ghydra/core/cache.py


# >>> generated from ghydra/core/diff.py (ef204fc8a80da5eb) — edit the core, then run scripts/gen_core.py
_CORE_DIFF_PROGRAM_FIELDS = tuple((name for name, _ in _CORE_CACHE_FINGERPRINT_FIELDS))

def _core_diff_name_set(values):
    """The non-empty names of a listing, as a set (order and repeats are noise)."""
    return {value for value in values if value}

def _core_diff_names(before, after):
    """The names added and removed between two sets.

    Args:
        before: The names of the first snapshot.
        after: The names of the second one.

    Returns:
        dict: ``added`` and ``removed`` (sorted, so the answer is stable) plus
              both counts.
    """
    return {'added': sorted(after - before), 'removed': sorted(before - after), 'count_a': len(before), 'count_b': len(after)}

def _section_diff(before, after, before_complete, after_complete):
    """The names added and removed between two listings, and how sure we are.

    A removal is a claim about the *second* listing: "this name is not in B". If
    B was never read to its end, the name may simply not have been read — so the
    removal is reported as "not seen in B", and the section says it is
    incomplete. The same reasoning applies to an addition against A.

    Args:
        before: The names of the first listing.
        after: The names of the second one.
        before_complete: Whether the first listing was read to its end.
        after_complete: Whether the second listing was read to its end.

    Returns:
        dict: ``added``, ``removed`` (each with a ``seen`` variant), the counts
              and ``complete``.
    """
    added = sorted(after - before)
    removed = sorted(before - after)
    added_certain = added if before_complete else []
    removed_certain = removed if after_complete else []
    return {'added': added_certain, 'removed': removed_certain, 'added_not_seen': [] if before_complete else added, 'removed_not_seen': [] if after_complete else removed, 'count_a': len(before), 'count_b': len(after), 'complete': before_complete and after_complete}

def _core_diff_snapshots(a, b):
    """What changed between two snapshots, section by section.

    Args:
        a: The first snapshot: ``program``, ``functions``, ``imports``,
           ``strings`` and the ``*_complete`` flags.
        b: The second one, in the same shape.

    Returns:
        dict: ``functions`` (added/removed/renamed, with counts and whether both
              listings were complete), ``imports``, ``strings``,
              ``program_changed``, ``changed`` and a ``summary`` of counts.
    """
    by_addr_a = {fn['address']: fn for fn in a.get('functions') or [] if fn.get('address')}
    by_addr_b = {fn['address']: fn for fn in b.get('functions') or [] if fn.get('address')}
    added: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    renamed: List[Dict[str, Any]] = []
    for address, fn in sorted(by_addr_b.items()):
        if address not in by_addr_a:
            added.append({'address': address, 'name': fn.get('name')})
        elif fn.get('name') != by_addr_a[address].get('name'):
            renamed.append({'address': address, 'from': by_addr_a[address].get('name'), 'to': fn.get('name')})
    for address, fn in sorted(by_addr_a.items()):
        if address not in by_addr_b:
            removed.append({'address': address, 'name': fn.get('name')})
    imports = _section_diff(_core_diff_name_set(a.get('imports') or []), _core_diff_name_set(b.get('imports') or []), bool(a.get('imports_complete', True)), bool(b.get('imports_complete', True)))
    strings = _section_diff(_core_diff_name_set(a.get('strings') or []), _core_diff_name_set(b.get('strings') or []), bool(a.get('strings_complete', True)), bool(b.get('strings_complete', True)))
    result: Dict[str, Any] = {'program': {'a': a.get('program') or {}, 'b': b.get('program') or {}}, 'program_changed': (a.get('program') or {}) != (b.get('program') or {}), 'functions': {'added': added, 'removed': removed, 'renamed': renamed, 'count_a': len(by_addr_a), 'count_b': len(by_addr_b), 'complete': bool(a.get('functions_complete', True)) and bool(b.get('functions_complete', True))}, 'imports': imports, 'strings': strings}
    result['changed'] = bool(added or removed or renamed or imports['added'] or imports['removed'] or strings['added'] or strings['removed'] or result['program_changed'])
    result['complete'] = bool(result['functions']['complete'] and imports['complete'] and strings['complete'])
    result['incomplete_sections'] = [name for name, section in (('functions', result['functions']), ('imports', imports), ('strings', strings)) if not section.get('complete', True)]
    result['summary'] = {'functions_added': len(added), 'functions_removed': len(removed), 'functions_renamed': len(renamed), 'imports_added': len(imports['added']), 'imports_removed': len(imports['removed']), 'strings_added': len(strings['added']), 'strings_removed': len(strings['removed']), 'program_changed': result['program_changed']}
    return result
# <<< end generated from ghydra/core/diff.py


# >>> generated from ghydra/core/fleet.py (c80eb884de60cc6d) — edit the core, then run scripts/gen_core.py
_CORE_FLEET_KINDS = ('overview', 'has_function', 'has_import', 'has_string', 'xrefs_to')

_CORE_FLEET_IDENTITY_FIELDS = ('programId', 'path', 'executablePath', 'imageBase')

def _core_fleet_identity_of(program):
    """The key two instances serving the same file share.

    ``programId`` is project + pathname, and is what the plugin already uses to
    name a program. The path is the fallback. A program with none of them has no
    identity (``""``), which the caller reports rather than merging every
    stranger together.

    Args:
        program: The ``result`` of ``/program`` (any shape).

    Returns:
        str: The identity, or the empty string when the program has none.
    """
    if not isinstance(program, dict):
        return ''
    for key in _CORE_FLEET_IDENTITY_FIELDS:
        value = program.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ''

def _core_fleet_merge(seen, kind, target, unreachable=None):
    """Merge what every reachable instance answered into one report.

    Args:
        seen: One entry per instance that answered: ``port``, ``identity``,
              ``name``, ``program`` and ``answer`` (itself a dict with
              ``ok``/``present``/``detail``/``complete``).
        kind: The question, echoed in the report.
        target: What the question was about (``None`` for an overview).
        unreachable: The ports that did not answer, with their reason.

    Returns:
        dict: The envelope — one row per *binary*, the counts, the members that
              could not answer, the rows that were partial or truncated.
    """
    members: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for entry in seen:
        identity = entry.get('identity')
        if not identity:
            continue
        answer = entry.get('answer') or {}
        existing = members.get(identity)
        if existing is None:
            members[identity] = {'identity': identity, 'name': entry.get('name'), 'ports': [entry.get('port')], 'program': entry.get('program'), 'answer': answer}
            order.append(identity)
        else:
            existing['ports'].append(entry.get('port'))
            if existing['answer'].get('present') != answer.get('present'):
                existing.setdefault('disagreements', []).append({'port': entry.get('port'), 'answer': answer})
    rows = []
    for identity in order:
        member = members[identity]
        answer = member.get('answer') or {}
        row = {'identity': identity, 'name': member.get('name'), 'ports': member['ports'], 'present': bool(answer.get('present')), 'ok': bool(answer.get('ok')), 'detail': answer.get('detail') or {}}
        if answer.get('complete') is False:
            row['complete'] = False
        if member.get('disagreements'):
            row['disagreements'] = member['disagreements']
        rows.append(row)
    partial = [row['identity'] for row in rows if not row['ok']]
    truncated = [row['identity'] for row in rows if row.get('complete') is False]
    missing = list(unreachable or [])
    return {'success': True, 'result': {'kind': kind, 'target': target, 'binaries': rows, 'count': len(rows), 'with_it': sum((1 for row in rows if row['present'])), 'without_it': sum((1 for row in rows if row['ok'] and (not row['present']))), 'unreachable': missing, 'partial': partial, 'truncated': truncated, 'ok': not partial and (not missing)}}
# <<< end generated from ghydra/core/fleet.py


# >>> generated from ghydra/core/capabilities.py (07aad7e52b759946) — edit the core, then run scripts/gen_core.py
_CORE_CAPABILITY_RULES = ({'id': 'T1055', 'name': 'Process Injection', 'tactic': 'Defense Evasion / Privilege Escalation', 'imports': ('VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'NtCreateThreadEx', 'QueueUserAPC', 'SetThreadContext', 'NtMapViewOfSection'), 'strings': ()}, {'id': 'T1057', 'name': 'Process Discovery', 'tactic': 'Discovery', 'imports': ('CreateToolhelp32Snapshot', 'Process32First', 'Process32Next', 'EnumProcesses', 'NtQuerySystemInformation'), 'strings': ()}, {'id': 'T1082', 'name': 'System Information Discovery', 'tactic': 'Discovery', 'imports': ('GetSystemInfo', 'GetVersionEx', 'GetComputerName', 'GetUserName', 'GetDiskFreeSpace', 'RegQueryValueEx'), 'strings': ()}, {'id': 'T1105', 'name': 'Ingress Tool Transfer', 'tactic': 'Command and Control', 'imports': ('URLDownloadToFile', 'WinHttpOpen', 'InternetOpenUrl', 'HttpSendRequest', 'curl_easy_perform', 'recv', 'WSARecv'), 'strings': ('http://', 'https://', 'Mozilla/', 'User-Agent', 'download')}, {'id': 'T1071', 'name': 'Application Layer Protocol', 'tactic': 'Command and Control', 'imports': ('WSAConnect', 'InternetConnect', 'HttpOpenRequest', 'WSAStartup', 'connect', 'send'), 'strings': ()}, {'id': 'T1486', 'name': 'Data Encrypted for Impact', 'tactic': 'Impact', 'imports': ('CryptEncrypt', 'CryptGenKey', 'BCryptEncrypt', 'CryptDeriveKey'), 'strings': ('YOUR FILES', 'ransom', 'decrypt', '.locked', 'bitcoin', 'restore your', 'encrypted')}, {'id': 'T1497', 'name': 'Virtualization / Sandbox Evasion', 'tactic': 'Defense Evasion / Discovery', 'imports': ('IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'GetTickCount', 'Sleep', 'NtQueryInformationProcess'), 'strings': ('VMware', 'VirtualBox', 'QEMU', 'Sandbox', 'VBox', 'ollydbg')}, {'id': 'T1113', 'name': 'Screen Capture', 'tactic': 'Collection', 'imports': ('BitBlt', 'GetDC', 'CreateCompatibleBitmap', 'PrintWindow', 'GetWindowDC'), 'strings': ()}, {'id': 'T1547', 'name': 'Boot or Logon Autostart Execution', 'tactic': 'Persistence', 'imports': ('CreateService', 'OpenSCManager', 'RegSetValueEx', 'ShellExecute'), 'strings': ('\\CurrentVersion\\Run', '\\RunOnce', 'schtasks', 'startup')}, {'id': 'T1027', 'name': 'Obfuscated Files or Information', 'tactic': 'Defense Evasion', 'imports': ('VirtualProtect', 'GetProcAddress', 'LoadLibraryA', 'LoadLibraryW', 'LdrLoadDll'), 'strings': ('base64', 'obfuscat')})

_CORE_CAP_IMPORT_KEYS = ('name', 'label', 'symbol', 'value')

_CORE_CAP_STRING_KEYS = ('value', 'name', 'string', 'text')

_CORE_CAP_ADDRESS_KEYS = ('address', 'addr', 'offset')

def _core_cap_items(response):
    if not isinstance(response, dict) or not response.get('success', False):
        return []
    payload = response.get('result')
    if not isinstance(payload, list):
        return []
    return [item for item in payload if isinstance(item, dict)]

def _core_cap_text(item, keys):
    for key in keys:
        value = item.get(key)
        if isinstance(value, str) and value:
            return value
    return ''

def _core_cap_address(item):
    for key in _CORE_CAP_ADDRESS_KEYS:
        value = item.get(key)
        if isinstance(value, (str, int)) and value != '':
            return str(value)
    return ''

def _core_cap_evidence(items, keys, patterns, kind):
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for item in items:
        text = _core_cap_text(item, keys)
        if not text:
            continue
        lowered = text.lower()
        for pattern in patterns:
            if pattern.lower() in lowered:
                marker = (kind, text)
                if marker not in seen:
                    seen.add(marker)
                    found.append({'kind': kind, 'name': text[:120], 'address': _core_cap_address(item), 'matched': pattern})
                break
    return found

def _core_build_capability_report(program, imports, strings, include_strings=True):
    """Compose the three envelopes into a ranked capability triage report."""
    import_items = _core_cap_items(imports)
    string_items = _core_cap_items(strings) if include_strings else []
    failures = []
    for label, response in (('imports', imports), ('strings', strings)):
        if label == 'strings' and (not include_strings):
            continue
        if isinstance(response, dict) and response.get('success') is False:
            failures.append(label)
    findings = []
    for rule in _CORE_CAPABILITY_RULES:
        import_hits = _core_cap_evidence(import_items, _CORE_CAP_IMPORT_KEYS, rule['imports'], 'import')
        string_hits = _core_cap_evidence(string_items, _CORE_CAP_STRING_KEYS, rule['strings'], 'string')
        score = 2 * len(import_hits) + len(string_hits)
        if score < 2:
            continue
        confidence = 'high' if score >= 6 else 'medium' if score >= 3 else 'low'
        findings.append({'id': rule['id'], 'name': rule['name'], 'tactic': rule['tactic'], 'confidence': confidence, 'score': score, 'import_matches': len(import_hits), 'string_matches': len(string_hits), 'evidence': (import_hits + string_hits)[:6]})
    findings.sort(key=lambda finding: (-finding['score'], finding['id']))
    name = ''
    if isinstance(program, dict) and isinstance(program.get('result'), dict):
        name = program['result'].get('name') or ''
    return {'success': True, 'result': {'program': name, 'summary': {'imports_scanned': len(import_items), 'strings_scanned': len(string_items), 'rules': len(_CORE_CAPABILITY_RULES), 'techniques_matched': len(findings)}, 'failures': failures, 'findings': findings, 'method': 'Heuristic import/string matching; a lead for an analyst, not a verdict.'}}
# <<< end generated from ghydra/core/capabilities.py


# >>> generated from ghydra/core/contextpack.py (52886803566460de) — edit the core, then run scripts/gen_core.py
_CORE_CONTEXT_TEMPLATES = {'what_it_does': re.compile('o que (esse|esse|esta|essa|este|a função|the function|it) |what .*(does|do)|o que faz|descompil|decompil', re.IGNORECASE), 'data_origin': re.compile('de onde|quem (escreve|lê|le|leu|escreveu)|where .*(from|written|read)|who (writes|reads)|xref|referên|referen', re.IGNORECASE), 'what_changed': re.compile('o que mudou|what changed|mudou|diff|desde a última|since last', re.IGNORECASE)}

_CORE_CONTEXT_CHAR_PER_TOKEN = 4

def _core_context_classify(question):
    """Map a free-form question to one of the three MVP templates."""
    for template, pattern in _CORE_CONTEXT_TEMPLATES.items():
        if pattern.search(question or ''):
            return template
    return 'overview'

def _core_context_tokens(text):
    return max(1, len(text) // _CORE_CONTEXT_CHAR_PER_TOKEN)

def _core_build_context_pack(question, template, program, sections, budget_tokens=4000):
    """Assemble the fetched sections into one budgeted dossier.

    sections: ordered dicts {title, body, citations} in DESCENDING priority —
    the first section is the answer the caller asked for and is never dropped,
    only truncated. Everything after it is dropped whole, oldest first, until
    the pack fits; each drop is recorded with its reason.
    """
    budget_tokens = max(200, int(budget_tokens))
    included = []
    omitted = []
    citations = []
    seen_citations = set()
    used = 0
    header = _core_context_tokens(f'Context pack: {question}')
    for index, section in enumerate(sections):
        title = str(section.get('title', 'section'))
        body = str(section.get('body', ''))
        section_citations = [str(c) for c in section.get('citations') or []]
        if index == 0:
            room = budget_tokens - header - used - _core_context_tokens(title)
            if _core_context_tokens(body) > room > 0:
                keep_chars = room * _CORE_CONTEXT_CHAR_PER_TOKEN
                body = body[:keep_chars].rsplit('\n', 1)[0]
                omitted.append({'section': title, 'reason': f'truncated to fit {budget_tokens} tokens'})
        elif used + _core_context_tokens(title) + _core_context_tokens(body) + header > budget_tokens:
            omitted.append({'section': title, 'reason': 'dropped: over the token budget'})
            continue
        used += _core_context_tokens(title) + _core_context_tokens(body)
        included.append({'title': title, 'body': body, 'citations': section_citations})
        for citation in section_citations:
            if citation not in seen_citations:
                seen_citations.add(citation)
                citations.append(citation)
    return {'success': True, 'result': {'question': question, 'template': template, 'program': program, 'sections': included, 'citations': citations, 'omitted': omitted, 'budget_tokens': budget_tokens, 'used_tokens': header + used, 'method': 'Composed from already-fetched endpoints; ranked by relevance to the question, truncated by budget. Every address is citable.'}}
# <<< end generated from ghydra/core/contextpack.py


# >>> generated from ghydra/core/telemetry.py (58f503bc88f0d56d) — edit the core, then run scripts/gen_core.py
_CORE_TELEMETRY_MAX_BYTES = 1000000

_CORE_TELEMETRY_KEEP_LINES = 2000

_CORE_TELEMETRY_INSPECTION_TOOLS = ('functions_get', 'functions_decompile', 'analysis_callers', 'analysis_callees', 'xrefs_list', 'inspect_address')

_CORE_TELEMETRY_LISTING_TOOLS = ('functions_list', 'data_list', 'symbols_list', 'variables_list')

def _core_telemetry_recent(entries, days, now=None):
    """The entries inside the last ``days`` days.

    Args:
        entries: The rows of the log (as :func:`read_entries` returns them).
        days: The size of the window, at least one day.
        now: The current epoch time; passed in so the answer is reproducible.

    Returns:
        list: The entries whose timestamp is inside the window.
    """
    import time as _time
    moment = _time.time() if now is None else now
    cutoff = moment - max(1, int(days)) * 86400
    return [entry for entry in entries if float(entry.get('ts') or 0) >= cutoff]

def _core_telemetry_recommendations(entries):
    """Name the composed tool when the log shows the pattern it replaces."""
    found: List[str] = []
    counts: Dict[str, int] = {}
    slow: Dict[str, float] = {}
    for entry in entries:
        tool = str(entry.get('tool'))
        counts[tool] = counts.get(tool, 0) + 1
        if entry.get('ok'):
            slow[tool] = max(slow.get(tool, 0.0), float(entry.get('ms') or 0))
    inspection = sum((counts.get(name, 0) for name in _CORE_TELEMETRY_INSPECTION_TOOLS))
    if inspection >= 4:
        found.append(f'{inspection} inspection calls in the window: analysis_context_pack(question, address) answers that pattern in one call, with a token budget and citable addresses.')
    listing = sum((counts.get(name, 0) for name in _CORE_TELEMETRY_LISTING_TOOLS))
    if listing >= 4:
        found.append(f'{listing} listing calls: programs_overview composes the counts and imports in one call, and a page takes limit/offset.')
    batch = counts.get('functions_decompile', 0)
    if batch >= 4:
        found.append(f'{batch} single decompiles: functions_batch_decompile takes a list (async_mode=True for a long batch).')
    for tool, worst in sorted(slow.items(), key=lambda item: -item[1])[:3]:
        if worst >= 500:
            found.append(f'{tool} took up to {worst:.0f} ms: consider async_mode=True or a narrower request.')
    return found[:5]

def _core_telemetry_summarize(entries, days=7, path=''):
    """Aggregate the log rows into the report the CLI and the tool share.

    Args:
        entries: The rows inside the window (see :func:`filter_recent`).
        days: The window, echoed in the report.
        path: Where the log lives, echoed so the reader can open it.

    Returns:
        dict: call and failure totals per tool (the 25 busiest), the error codes
              seen, the advice, and the path of the log. An empty window says so
              instead of answering with an empty table.
    """
    totals: Dict[str, Dict[str, Any]] = {}
    codes: Dict[str, int] = {}
    for entry in entries:
        tool = str(entry.get('tool'))
        row = totals.setdefault(tool, {'tool': tool, 'calls': 0, 'failed': 0, 'ms_total': 0.0, 'ms_max': 0.0, 'tokens': 0})
        row['calls'] += 1
        if not entry.get('ok'):
            row['failed'] += 1
        row['ms_total'] += float(entry.get('ms') or 0)
        row['ms_max'] = max(row['ms_max'], float(entry.get('ms') or 0))
        row['tokens'] += int(entry.get('tokens') or 0)
        code = entry.get('code')
        if code:
            codes[str(code)] = codes.get(str(code), 0) + 1
    rows = []
    for row in sorted(totals.values(), key=lambda item: -item['calls']):
        rows.append({**row, 'ms_avg': round(row['ms_total'] / row['calls'], 1), 'ms_max': round(row['ms_max'], 1)})
    report: Dict[str, Any] = {'days': days, 'calls': len(entries), 'tools': rows[:25], 'error_codes': codes, 'recommendations': _core_telemetry_recommendations(entries), 'path': path}
    if not entries:
        report['message'] = 'no telemetry recorded in this window'
    return report
# <<< end generated from ghydra/core/telemetry.py


# >>> generated from ghydra/core/taint.py (46f670da8b2fa636) — edit the core, then run scripts/gen_core.py
_CORE_TAINT_PAGE_LIMIT = 1000

_CORE_TAINT_MAX_PAGES = 5

_CORE_TAINT_CALL_OPCODES = {7, 8}

_CORE_TAINT_CONFIDENCE_DIRECT = 'direct'

_CORE_TAINT_CONFIDENCE_REACHABLE = 'reachable'

_CORE_TAINT_DISCLAIMER = "These are hypotheses from pcode and the call graph, not proof of exploitability. Branches are not modelled; a 'direct' finding means the sink call appears after the source call in the same function."

def _core_taint_looks_like_address(text):
    """Whether a string is an address rather than a name.

    Ghidra writes an address as unprefixed hexadecimal (`00401000`, `140001234`),
    and every hex digit is also a legal character in a symbol name - so this is a
    heuristic, used only to decide whether a value that arrived in the `function`
    field can be read as an address. A name that is all hex digits is rare enough
    that the alternative (a wasted containing-function lookup) is worse.
    """
    value = str(text or '').strip()
    if not value:
        return False
    if value.lower().startswith('0x'):
        value = value[2:]
    return bool(value) and all((char in '0123456789abcdefABCDEF' for char in value))

def _core_taint_result_of(envelope):
    """The payload of a successful envelope, or ``None``.

    A failed answer is not an empty result: it is no result, which the callers
    report as a gap rather than as an absence of evidence.
    """
    if isinstance(envelope, dict) and envelope.get('success', False):
        return envelope.get('result')
    return None

def _core_taint_site_for(calls, wanted, wanted_name):
    """The call site whose target is the wanted address or name.

    Args:
        calls: The calls of a function, each with ``target`` and ``at``.
        wanted: The address (or symbol) the sink resolved to.
        wanted_name: The name of the function the sink resolved to.

    Returns:
        str | None: The address of the first matching call, or ``None``.
    """
    wanted_lower = (wanted or '').lower()
    for call in calls:
        target = (call.get('target') or '').lower()
        if not target:
            continue
        if target == wanted_lower or (wanted_name or '').lower() in target:
            return call['at']
    return None

def _core_taint_address_key(address):
    """Sort key for an address: numeric order, unparseable values last.

    Returned as a tuple so ``sorted`` never compares an int with a string — a
    single odd address would otherwise raise and lose the whole report.
    """
    try:
        return (0, int(str(address), 16))
    except (TypeError, ValueError):
        return (1, 0)

def _core_taint_summarize(report):
    """The counts a report carries, shared by both surfaces.

    ``found`` is true only for a ``direct`` or ``reachable`` hypothesis: a pile
    of ``weak`` ones is not a finding.
    """
    hypotheses = report.get('hypotheses') or []
    by_confidence: Dict[str, int] = {}
    for item in hypotheses:
        key = item.get('confidence') or 'unknown'
        by_confidence[key] = by_confidence.get(key, 0) + 1
    return {'total': len(hypotheses), 'direct': by_confidence.get(_CORE_TAINT_CONFIDENCE_DIRECT, 0), 'reachable': by_confidence.get(_CORE_TAINT_CONFIDENCE_REACHABLE, 0), 'weak': by_confidence.get('weak', 0), 'found': bool(by_confidence.get(_CORE_TAINT_CONFIDENCE_DIRECT) or by_confidence.get(_CORE_TAINT_CONFIDENCE_REACHABLE))}
# <<< end generated from ghydra/core/taint.py


# >>> generated from ghydra/core/mission.py (05a2838bbe643615) — edit the core, then run scripts/gen_core.py
_CORE_MISSION_VERSION = 1

_CORE_MISSION_DEFAULT_CALLS = 60

_CORE_MISSION_DEFAULT_TOKENS = 200000

_CORE_MISSION_DEFAULT_SECONDS = 900

_CORE_MISSION_ERROR_NO_PROGRAM = 'MISSION_NO_PROGRAM'

_CORE_MISSION_ERROR_BUDGET = 'MISSION_BUDGET'

_CORE_MISSION_ERROR_BAD_FILE = 'MISSION_BAD_FILE'

_CORE_MISSION_STATUS_OPEN = 'open'

_CORE_MISSION_STATUS_VERIFIED = 'verified'

_CORE_MISSION_STATUS_UNVERIFIED = 'unverified'

_CORE_MISSION_STATUS_UNKNOWN = 'unknown'

def _core_mission_tokens_of(payload):
    """The token estimate of one answer: about four characters per token.

    Never zero: a call that answered nothing still cost a call, and a budget
    that counts it as free would let an empty loop run forever.
    """
    text = json.dumps(payload, default=str) if payload is not None else ''
    return max(1, len(text) // 4)

def _core_mission_budget_exhausted(calls, max_calls, tokens, max_tokens, elapsed, max_seconds=None):
    """Which budget is spent, in the order that matters, or ``None``.

    Args:
        calls: Calls already spent.
        max_calls: The call limit.
        tokens: Tokens already spent.
        max_tokens: The token limit.
        elapsed: Seconds since the mission started.
        max_seconds: The wall-clock limit, when the surface enforces one.

    Returns:
        str | None: The reason the mission must stop, in the words the report
                    uses, or ``None`` when there is room left.
    """
    if calls >= max_calls:
        return f'the call budget ({max_calls}) is spent'
    if tokens >= max_tokens:
        return f'the token budget ({max_tokens}) is spent'
    if max_seconds is not None and elapsed >= max_seconds:
        return f'the time budget ({max_seconds}s) is spent'
    return None

def _core_mission_budget_row(calls, max_calls, tokens, max_tokens, seconds, max_seconds=None):
    """The budget as the report shows it.

    ``max_seconds`` is included only when the caller enforces one, so a surface
    that has no wall clock does not advertise a limit it never checks.
    """
    row: Dict[str, Any] = {'calls': calls, 'max_calls': max_calls, 'tokens': tokens, 'max_tokens': max_tokens, 'seconds': round(float(seconds), 1)}
    if max_seconds is not None:
        row['max_seconds'] = max_seconds
    return row

def _core_mission_dossier(goal, mission_id, program, hints, budget, failed, skipped, findings, verification=None):
    """The dossier a human reads, and the artifact a CI job keeps.

    Args:
        goal: The objective, in the words the user gave.
        mission_id: The id the mission is stored under.
        program: The program fingerprint (``name``, ``executable_path``).
        hints: The hints read from the goal.
        budget: The row from :func:`budget_row`.
        failed: Why the mission stopped early, when it did.
        skipped: The steps that were not run, with the reason in their name.
        findings: The findings, each with id/title/kind/confidence/status and
                  the evidence digests behind it.
        verification: The re-read result, when the mission verified itself.

    Returns:
        str: The Markdown document.
    """
    lines = [f'# Mission: {goal}', '', f'- id: `{mission_id}`', f"- program: `{program.get('name') or '?'}` ({program.get('executable_path') or 'no path'})", f'- hints: {json.dumps(hints, ensure_ascii=False)}', f"- budget: {budget['calls']}/{budget['max_calls']} calls, ~{budget['tokens']} tokens, {budget['seconds']}s", '']
    if failed:
        lines.extend([f'**The mission stopped: {failed}**', ''])
    if skipped:
        lines.extend([f"Skipped steps: {', '.join(skipped)}", ''])
    lines.extend(['## Findings', ''])
    if not findings:
        lines.append('_No finding was recorded._')
    for finding in findings:
        lines.append(f"### {finding['id']} — {finding['title']}")
        lines.append('')
        lines.append(f"- kind: `{finding.get('kind')}`  confidence: `{finding.get('confidence')}`  status: `{finding.get('status')}`")
        if finding.get('detail'):
            detail = str(finding['detail'])
            cut = len(detail) > 2000
            lines.extend(['', '```', detail[:2000], '```'])
            if cut:
                lines.append(f'_(detail truncated to 2000 of {len(detail)} characters)_')
        for item in finding.get('evidence') or []:
            lines.append(f"- evidence: `{item.get('endpoint')}` (digest `{(item.get('digest') or '')[:16]}`)")
        lines.append('')
    if verification is not None:
        lines.extend(['## Verification', '', f"- evidence items re-read: {verification['checked']}", f"- findings verified: {verification['verified']}"])
        if verification.get('unverified'):
            lines.append(f"- **unverified: {', '.join(verification['unverified'])}** (their evidence moved or could not be re-read)")
        elif not verification.get('checked'):
            lines.append('- no evidence item was re-read, so no conclusion was verified')
        else:
            lines.append('- every conclusion still holds against its evidence')
        lines.append('')
    unknowns = [item for item in findings if item.get('status') == _CORE_MISSION_STATUS_UNKNOWN]
    lines.extend(['## Not determined', ''])
    if not unknowns and failed:
        lines.append(f'_The mission stopped before it could answer: {failed}_')
    elif not unknowns and (not findings):
        lines.append('_No question was answered, so nothing is undetermined yet._')
    elif not unknowns:
        lines.append('_Nothing was left undetermined._')
    for item in unknowns:
        lines.append(f"- {item['id']}: {item['title']} — {item.get('detail') or ''}".rstrip())
    lines.append('')
    return '\n'.join(lines)
# <<< end generated from ghydra/core/mission.py


# >>> generated from ghydra/core/bsim_compare.py (1fb581be77ed7508) — edit the core, then run scripts/gen_core.py
class _CoreBSimComparisonError(ValueError):
    """A malformed comparison or a broken selected-match identity binding."""

    def __init__(self, message, code='BSIM_COMPARISON_INVALID'):
        super().__init__(message)
        self.code = code

def _bsim_identity_error():
    raise _CoreBSimComparisonError('Selected BSim match identity does not match the snapshots', 'BSIM_IDENTITY_MISMATCH')

def _bsim_address(value):
    if not isinstance(value, str):
        _bsim_identity_error()
    match = re.fullmatch('(?:(.+)::)?(?:0[xX])?([0-9a-fA-F]+)', value)
    if not match:
        _bsim_identity_error()
    return (match.group(1) or '', int(match.group(2), 16))

def _bsim_same_address(first, second):
    space_a, offset_a = _bsim_address(first)
    space_b, offset_b = _bsim_address(second)
    return offset_a == offset_b and (not space_a or not space_b or space_a == space_b)

def _bsim_md5(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-fA-F]{32}', value):
        _bsim_identity_error()
    return value.lower()

def _bsim_status(complete, different):
    return {'complete': complete, 'status': 'incomplete' if not complete else 'different' if different else 'equal', 'equal': not different if complete else None, 'observed_differences': different}

def _bsim_change(field, before, after):
    return {'field': field, 'before': deepcopy(before), 'after': deepcopy(after)}

def _bsim_value_changes(before, after, path):
    if isinstance(before, dict) and isinstance(after, dict):
        changes = []
        for key in sorted(set(before) | set(after)):
            child = path + '.' + str(key)
            if key not in before or key not in after:
                change = _bsim_change(child, before.get(key), after.get(key))
                change['kind'] = 'added' if key not in before else 'removed'
                changes.append(change)
            else:
                changes.extend(_bsim_value_changes(before[key], after[key], child))
        return changes
    if isinstance(before, list) and isinstance(after, list):
        changes = []
        for index in range(max(len(before), len(after))):
            child = f'{path}[{index}]'
            if index >= len(before) or index >= len(after):
                change = _bsim_change(child, before[index] if index < len(before) else None, after[index] if index < len(after) else None)
                change['kind'] = 'added' if index >= len(before) else 'removed'
                changes.append(change)
            else:
                changes.extend(_bsim_value_changes(before[index], after[index], child))
        return changes
    if before != after or type(before) is not type(after):
        return [dict(_bsim_change(path, before, after), kind='changed')]
    return []

def _bsim_type_parts(descriptor):
    """Separate type edges from attributes without exposing local IDs as changes."""
    shape = deepcopy(descriptor)
    edges = {}
    kind = descriptor.get('kind')
    if not isinstance(kind, str):
        kind = ''
    for field in {'pointer': ('target',), 'array': ('element',), 'typedef': ('base',), 'bitfield': ('base',), 'function_definition': ('return_type',)}.get(kind, ()):
        edges[field] = shape.pop(field, None)
    collection = 'components' if kind in ('struct', 'union') else 'parameters' if kind == 'function_definition' else None
    if collection and isinstance(shape.get(collection), list):
        for index, item in enumerate(shape[collection]):
            if isinstance(item, dict):
                edges[f'{collection}[{index}].type'] = item.pop('type', None)
    return (shape, edges)

def _bsim_type_label(types, type_id):
    descriptor = types.get(type_id) if isinstance(type_id, str) else None
    if not isinstance(descriptor, dict):
        return None
    return {field: deepcopy(descriptor.get(field)) for field in ('kind', 'name', 'path', 'length')}

def _bsim_type_evidence(types, type_id):
    if _bsim_type_label(types, type_id) is None:
        return None
    reachable, pending = ({}, [type_id])
    while pending and len(reachable) < 256:
        current = pending.pop()
        if not isinstance(current, str) or current in reachable:
            continue
        descriptor = types.get(current)
        if isinstance(descriptor, dict):
            reachable[current] = deepcopy(descriptor)
            pending.extend(_bsim_type_parts(descriptor)[1].values())
    return {'root': type_id, 'types': reachable}

def _bsim_type_roots(function):
    roots = {}
    if 'return_type' in function:
        roots['return_type'] = function['return_type']
    parameters = function.get('parameters')
    if isinstance(parameters, list):
        for index, parameter in enumerate(parameters):
            if isinstance(parameter, dict) and 'type' in parameter:
                roots[f'parameters[{index}].type'] = parameter['type']
    return roots

def _bsim_type_inventory(snapshot):
    types = snapshot.get('types')
    types = types if isinstance(types, dict) else {}
    missing, cycles, visited, active = ([], [], set(), {})

    def visit(type_id, path, depth):
        if not isinstance(type_id, str) or not isinstance(types.get(type_id), dict):
            missing.append({'field': path, 'reason': 'missing_type'})
            return
        if type_id in active:
            cycles.append({'field': path, 'type_id': type_id, 'ancestor': active[type_id]})
            return
        if type_id in visited:
            return
        if len(visited) >= 256 or depth > 16:
            missing.append({'field': path, 'reason': 'type_graph_limit'})
            return
        visited.add(type_id)
        descriptor = types[type_id]
        if any((field not in descriptor for field in ('kind', 'name', 'path', 'length'))):
            missing.append({'field': path, 'reason': 'incomplete_type_descriptor'})
        kind = descriptor.get('kind')
        required = {'array': ('count',), 'enum': ('values',), 'struct': ('components',), 'union': ('components',), 'bitfield': ('bit_offset', 'bit_size'), 'function_definition': ('parameters', 'varargs', 'calling_convention')}
        if any((field not in descriptor for field in required.get(kind, ()))):
            missing.append({'field': path, 'reason': 'incomplete_type_descriptor'})
        collection = 'components' if kind in ('struct', 'union') else 'parameters'
        if kind in ('struct', 'union', 'function_definition'):
            members = descriptor.get(collection)
            fields = ('name', 'offset', 'length', 'type', 'bitfield') if collection == 'components' else ('ordinal', 'name', 'type')
            if not isinstance(members, list) or any((not isinstance(member, dict) or any((key not in member for key in fields)) for member in members)):
                missing.append({'field': path, 'reason': 'incomplete_type_members'})
        active[type_id] = path
        for field, child in _bsim_type_parts(descriptor)[1].items():
            visit(child, path + '.' + field, depth + 1)
        del active[type_id]
    function = snapshot['function']
    if 'return_type' not in function:
        missing.append({'field': 'return_type', 'reason': 'missing_type_root'})
    parameters = function.get('parameters')
    if not isinstance(parameters, list):
        missing.append({'field': 'parameters', 'reason': 'missing_type_roots'})
    else:
        for index, parameter in enumerate(parameters):
            if not isinstance(parameter, dict) or 'type' not in parameter:
                missing.append({'field': f'parameters[{index}].type', 'reason': 'missing_type_root'})
    for field, type_id in _bsim_type_roots(function).items():
        visit(type_id, field, 0)
    return {'complete': snapshot.get('types_complete') is True and (not missing), 'missing': missing, 'cycles': cycles, 'reachable_count': len(visited), 'reachable_ids': sorted(visited)}

def _bsim_compare_type(types_a, types_b, id_a, id_b, path):
    active, seen = (set(), set())

    def compare(a, b, field, depth):
        if not isinstance(a, str) or not isinstance(b, str):
            return []
        pair = (a, b)
        if pair in active or pair in seen or depth > 16 or (len(seen) >= 65536):
            return []
        first, second = (types_a.get(a), types_b.get(b))
        if not isinstance(first, dict) or not isinstance(second, dict):
            return []
        if any((key not in node for node in (first, second) for key in ('kind', 'name', 'path', 'length'))):
            return []
        active.add(pair)
        seen.add(pair)
        shape_a, edges_a = _bsim_type_parts(first)
        shape_b, edges_b = _bsim_type_parts(second)
        changes = _bsim_value_changes(shape_a, shape_b, field)
        for edge in sorted(set(edges_a) | set(edges_b)):
            child = field + '.' + edge
            if edge in edges_a and edge in edges_b:
                changes.extend(compare(edges_a[edge], edges_b[edge], child, depth + 1))
            elif edge in edges_b and _bsim_type_label(types_b, edges_b[edge]) is not None:
                changes.append(dict(_bsim_change(child, None, _bsim_type_label(types_b, edges_b[edge])), kind='added'))
            elif edge in edges_a and _bsim_type_label(types_a, edges_a[edge]) is not None:
                changes.append(dict(_bsim_change(child, _bsim_type_label(types_a, edges_a[edge]), None), kind='removed'))
        active.remove(pair)
        return changes
    return compare(id_a, id_b, path, 0)

def _bsim_code(snapshot):
    code = snapshot.get('code')
    if not isinstance(code, dict):
        return {'text': None, 'complete': False, 'reason': 'missing_code'}
    text = code.get('text')
    available = isinstance(text, str) and bool(text.strip())
    complete = available and code.get('complete') is True and (code.get('error') is None)
    return {'text': text if isinstance(text, str) else None, 'complete': complete, 'reason': None if complete else 'code_unavailable' if not available else 'decompilation_error' if code.get('error') is not None else 'truncated_code'}

def _bsim_unified_diff(before, after):
    lines = unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True), fromfile='target.c', tofile='reference.c')
    return ''.join((line if line.endswith('\n') else line + '\n\\ No newline at end of file\n' for line in lines))

_BSIM_INSTRUCTION_LIMIT = 1000

def _bsim_instructions(snapshot):
    """Detach bounded native listing evidence, never trusting a completeness flag."""
    evidence = snapshot.get('instructions')
    result = {'rows': [], 'complete': False, 'reasons': [], 'error': None, 'limit': _BSIM_INSTRUCTION_LIMIT, 'body_bytes': None, 'decoded_bytes': None}
    reasons = result['reasons']
    if not isinstance(evidence, dict):
        reasons.append('missing_instructions' if evidence is None else 'malformed_instructions')
        return result
    if type(evidence.get('complete')) is not bool or type(evidence.get('limit')) is not int or evidence['limit'] != _BSIM_INSTRUCTION_LIMIT:
        reasons.append('malformed_instruction_metadata')
    elif evidence['complete'] is not True:
        reasons.append('truncated_or_incomplete_instructions')
    error = evidence.get('error')
    if 'error' not in evidence or (error is not None and (not isinstance(error, str) or len(error) > 4096)):
        reasons.append('malformed_instruction_error')
    elif error is not None:
        result['error'] = error
        reasons.append('native_instruction_error')
    for field in ('body_bytes', 'decoded_bytes'):
        value = evidence.get(field)
        if type(value) is not int or not 0 <= value <= 2 ** 63 - 1:
            reasons.append('malformed_' + field)
        else:
            result[field] = value
    rows = evidence.get('rows')
    if not isinstance(rows, list):
        reasons.append('malformed_instruction_rows')
        return result
    if len(rows) > _BSIM_INSTRUCTION_LIMIT:
        reasons.append('instruction_row_limit')
    for index, row in enumerate(rows[:_BSIM_INSTRUCTION_LIMIT]):
        if not isinstance(row, dict):
            reasons.append(f'malformed_instruction_row[{index}]')
            continue
        address, mnemonic = (row.get('address'), row.get('mnemonic'))
        operands, operand_types = (row.get('operands'), row.get('operand_types'))
        encoded, length = (row.get('bytes'), row.get('length'))
        if not (isinstance(address, str) and 0 < len(address) <= 512 and (re.fullmatch('[^\\r\\n]+::(?:0[xX])?[0-9a-fA-F]+', address) is not None) and isinstance(mnemonic, str) and (0 < len(mnemonic) <= 256) and isinstance(operands, list) and (len(operands) <= 64) and isinstance(operand_types, list) and (len(operands) == len(operand_types)) and all((isinstance(text, str) and len(text) <= 4096 for text in operands)) and all((type(value) is int and -2 ** 31 <= value < 2 ** 31 for value in operand_types)) and (type(length) is int) and (0 < length <= 4096) and isinstance(encoded, str) and (len(encoded) == length * 2) and (re.fullmatch('[0-9A-F]+', encoded) is not None)):
            reasons.append(f'malformed_instruction_row[{index}]')
            continue
        if len(address) + len(mnemonic) + len(encoded) + sum(map(len, operands)) > 16384:
            reasons.append(f'malformed_instruction_row[{index}]')
            continue
        result['rows'].append({'address': address, 'mnemonic': mnemonic, 'operands': list(operands), 'operand_types': list(operand_types), 'bytes': encoded, 'length': length})
    decoded = sum((row['length'] for row in result['rows']))
    if result['decoded_bytes'] is not None and result['decoded_bytes'] != decoded:
        reasons.append('decoded_byte_count_mismatch')
    if result['body_bytes'] is not None and result['decoded_bytes'] is not None and (result['body_bytes'] != result['decoded_bytes']):
        reasons.append('undecoded_or_invalid_body_bytes')
    if not result['rows']:
        reasons.append('no_decoded_instructions')
    result['complete'] = not reasons
    return result

def _bsim_compare_instructions(source, reference, language_a, language_b):
    """Bounded listing sequence alignment, not native correlation or semantics."""
    rows = []
    summary = {'equal': 0, 'changed': 0, 'inserted': 0, 'deleted': 0, 'unknown': 0, 'source_rows': len(source['rows']), 'reference_rows': len(reference['rows'])}
    comparable = isinstance(language_a, str) and bool(language_a) and (language_a == language_b)
    reason = None if comparable else 'language_mismatch' if isinstance(language_a, str) and isinstance(language_b, str) and (language_a != language_b) else 'missing_language'

    def append(first, second):
        unobserved = None
        if first is None:
            status = 'inserted' if source['complete'] else 'unknown'
            if status == 'unknown':
                unobserved = 'source'
        elif second is None:
            status = 'deleted' if reference['complete'] else 'unknown'
            if status == 'unknown':
                unobserved = 'reference'
        else:
            status = 'equal' if all((first[field] == second[field] for field in ('mnemonic', 'operands', 'operand_types', 'bytes', 'length'))) else 'changed'
        row = {'status': status, 'source': first, 'reference': second}
        if unobserved is not None:
            row['unobserved'] = unobserved
        rows.append(row)
        summary[status] += 1
    if comparable:
        key = lambda row: (row['mnemonic'], tuple(row['operand_types']))
        matcher = SequenceMatcher(None, [key(row) for row in source['rows']], [key(row) for row in reference['rows']], autojunk=False)
        for operation, a_start, a_end, b_start, b_end in matcher.get_opcodes():
            first, second = (source['rows'][a_start:a_end], reference['rows'][b_start:b_end])
            paired = min(len(first), len(second)) if operation in ('equal', 'replace') else 0
            for index in range(paired):
                append(first[index], second[index])
            for row in first[paired:]:
                append(row, None)
            for row in second[paired:]:
                append(None, row)
    complete = comparable and source['complete'] and reference['complete']
    different = any((summary[status] for status in ('changed', 'inserted', 'deleted')))
    result = dict(_bsim_status(complete, different), kind='native_instruction_sequence', rows=rows, summary=summary, reason=reason, source_complete=source['complete'], reference_complete=reference['complete'], reasons={'source': list(source['reasons']), 'reference': list(reference['reasons'])})
    if reason == 'language_mismatch':
        result['status'] = 'not_comparable'
    return result

def _core_bsim_compare_match(selection, target, reference):
    """Compare selected native evidence; never read, apply, import, or mutate it.

    Raises BSimComparisonError with code BSIM_COMPARISON_INVALID for malformed
    envelopes, or BSIM_IDENTITY_MISMATCH for any broken identity/stamp binding.
    A successful identity check does not imply complete or interchangeable code.
    """
    if not isinstance(selection, dict) or not isinstance(target, dict) or (not isinstance(reference, dict)):
        raise _CoreBSimComparisonError('Comparison requires selection and snapshot objects')
    selected = selection.get('match')
    binding = selection.get('target')
    inspected = reference.get('snapshot')
    if not isinstance(selected, dict) or not isinstance(binding, dict) or (not isinstance(inspected, dict)):
        raise _CoreBSimComparisonError('Comparison requires selected match and reference snapshot')
    if not all((isinstance(snapshot.get(field), dict) for snapshot in (target, inspected) for field in ('program', 'function'))):
        raise _CoreBSimComparisonError('Comparison requires program and function identities')
    match_id = selection.get('match_id')
    if not isinstance(match_id, str) or not match_id or reference.get('match_id') != match_id or (selected.get('match_id') != match_id) or (reference.get('identity_verified') is not True):
        _bsim_identity_error()
    if _bsim_md5(selected.get('executable_md5')) != _bsim_md5(inspected['program'].get('md5')) or _bsim_md5(binding.get('md5')) != _bsim_md5(target['program'].get('md5')) or (not _bsim_same_address(binding.get('address'), target['function'].get('address'))) or (not _bsim_same_address(selected.get('address', selected.get('function_address')), inspected['function'].get('address'))) or (not isinstance(binding.get('modification'), int)) or isinstance(binding.get('modification'), bool) or (type(target.get('modification')) is not int) or (binding['modification'] != target['modification']):
        _bsim_identity_error()
    warnings = []
    for field, message in (('language', 'Architecture/language differs between target and reference'), ('compiler', 'Compiler differs between target and reference'), ('pointer_size', 'Pointer size differs between target and reference')):
        before, after = (target['program'].get(field), inspected['program'].get(field))
        if before is None or after is None:
            warnings.append(f'Cannot compare program {field}: metadata unavailable')
        elif before != after:
            warnings.append(message)
    indexed_name = selected.get('function', selected.get('function_name', selected.get('name')))
    if isinstance(indexed_name, str) and indexed_name != inspected['function'].get('name'):
        warnings.append('Indexed match name differs from the current reference function name')
    code_a, code_b = (_bsim_code(target), _bsim_code(inspected))
    code_complete = code_a['complete'] and code_b['complete']
    code_different = code_a['text'] is not None and code_b['text'] is not None and (code_a['text'] != code_b['text'])
    code = dict(_bsim_status(code_complete, code_different), kind='textual_unified_c', source_complete=code_a['complete'], reference_complete=code_b['complete'], unified_diff=_bsim_unified_diff(code_a['text'], code_b['text']) if code_a['text'] is not None and code_b['text'] is not None else None)
    instructions_a, instructions_b = (_bsim_instructions(target), _bsim_instructions(inspected))
    instructions = _bsim_compare_instructions(instructions_a, instructions_b, target['program'].get('language'), inspected['program'].get('language'))
    function_a, function_b = (target['function'], inspected['function'])
    types_a = target.get('types')
    if not isinstance(types_a, dict):
        types_a = {}
    types_b = inspected.get('types')
    if not isinstance(types_b, dict):
        types_b = {}
    inventory_a, inventory_b = (_bsim_type_inventory(target), _bsim_type_inventory(inspected))
    signature_changes, type_differences, conflicts = ([], [], [])
    missing_signature = {'source': [], 'reference': []}
    required = ('name', 'prototype', 'calling_convention', 'varargs', 'return_type', 'parameters', 'comment')
    for side, function in (('source', function_a), ('reference', function_b)):
        missing_signature[side].extend((field for field in required if field not in function))
        if not isinstance(function.get('name'), str):
            missing_signature[side].append('name')
        parameters = function.get('parameters')
        if not isinstance(parameters, list):
            missing_signature[side].append('parameters')
        else:
            for index, parameter in enumerate(parameters):
                for field in ('ordinal', 'name', 'type'):
                    if not isinstance(parameter, dict) or field not in parameter:
                        missing_signature[side].append(f'parameters[{index}].{field}')

    def add_signature(field, before, after):
        if before != after:
            signature_changes.append(_bsim_change(field, before, after))
    for field in ('prototype', 'calling_convention', 'varargs', 'comment'):
        if field in function_a and field in function_b:
            add_signature(field, function_a[field], function_b[field])
    if isinstance(function_a.get('name'), str) and isinstance(function_b.get('name'), str):
        for field, index in (('namespace', 0), ('name', 2)):
            first, second = (function_a['name'].rpartition('::'), function_b['name'].rpartition('::'))
            add_signature(field, first[index], second[index])
    roots_a, roots_b = (_bsim_type_roots(function_a), _bsim_type_roots(function_b))
    for field in sorted(set(roots_a) | set(roots_b)):
        if field in roots_a and field in roots_b:
            changes = _bsim_compare_type(types_a, types_b, roots_a[field], roots_b[field], field)
            type_differences.extend(changes)
            if changes:
                signature_changes.append(_bsim_change(field, _bsim_type_evidence(types_a, roots_a[field]), _bsim_type_evidence(types_b, roots_b[field])))
        elif field.startswith('parameters[') and field in roots_b and isinstance(function_a.get('parameters'), list) and (int(field.split('[', 1)[1].split(']', 1)[0]) >= len(function_a['parameters'])):
            label = _bsim_type_label(types_b, roots_b[field])
            if label is not None:
                type_differences.append(dict(_bsim_change(field, None, label), kind='added'))
        elif field.startswith('parameters[') and field in roots_a and isinstance(function_b.get('parameters'), list) and (int(field.split('[', 1)[1].split(']', 1)[0]) >= len(function_b['parameters'])):
            label = _bsim_type_label(types_a, roots_a[field])
            if label is not None:
                type_differences.append(dict(_bsim_change(field, label, None), kind='removed'))
    by_path_a, by_path_b = ({}, {})
    for types, by_path, inventory in ((types_a, by_path_a, inventory_a), (types_b, by_path_b, inventory_b)):
        for type_id in inventory['reachable_ids']:
            descriptor = types[type_id]
            if isinstance(descriptor, dict) and isinstance(descriptor.get('path'), str):
                by_path.setdefault(descriptor['path'], []).append(type_id)
    for path in sorted(set(by_path_a) & set(by_path_b)):
        for id_a in sorted(by_path_a[path]):
            for id_b in sorted(by_path_b[path]):
                changes = _bsim_compare_type(types_a, types_b, id_a, id_b, 'type')
                if changes:
                    conflicts.append({'path': path, 'source_id': id_a, 'reference_id': id_b, 'differences': changes})
    parameters_a, parameters_b = (function_a.get('parameters'), function_b.get('parameters'))
    if isinstance(parameters_a, list) and isinstance(parameters_b, list):
        add_signature('parameter_count', len(parameters_a), len(parameters_b))
        names_a = [name for parameter in parameters_a if isinstance(parameter, dict) and isinstance((name := parameter.get('name')), str)]
        names_b = [name for parameter in parameters_b if isinstance(parameter, dict) and isinstance((name := parameter.get('name')), str)]
        if len(names_a) == len(parameters_a) == len(names_b) == len(parameters_b) and len(set(names_a)) == len(names_a) and (sorted(names_a) == sorted(names_b)):
            add_signature('parameter_order', names_a, names_b)
        for index in range(max(len(parameters_a), len(parameters_b))):
            first = parameters_a[index] if index < len(parameters_a) else None
            second = parameters_b[index] if index < len(parameters_b) else None
            if index >= len(parameters_a) or index >= len(parameters_b):

                def describe(parameter, types):
                    if not isinstance(parameter, dict):
                        return None
                    return dict(deepcopy(parameter), type=_bsim_type_evidence(types, parameter.get('type')))
                signature_changes.append(_bsim_change(f'parameters[{index}]', describe(first, types_a), describe(second, types_b)))
            elif isinstance(first, dict) and isinstance(second, dict):
                for field in ('ordinal', 'name'):
                    if field in first and field in second:
                        add_signature(f'parameters[{index}].{field}', first[field], second[field])
    types_complete = inventory_a['complete'] and inventory_b['complete']
    signature_complete = types_complete and (not any(missing_signature.values()))
    signature = dict(_bsim_status(signature_complete, bool(signature_changes)), changes=signature_changes)
    type_comparison = dict(_bsim_status(types_complete, bool(type_differences or conflicts)), differences=type_differences, conflicts=conflicts, cycles={'source': inventory_a['cycles'], 'reference': inventory_b['cycles']})
    evidence = {'source': {'code': {key: value for key, value in code_a.items() if key != 'text'}, 'instructions': {key: value for key, value in instructions_a.items() if key != 'rows'}, 'types': inventory_a, 'missing_signature': sorted(set(missing_signature['source']))}, 'reference': {'code': {key: value for key, value in code_b.items() if key != 'text'}, 'instructions': {key: value for key, value in instructions_b.items() if key != 'rows'}, 'types': inventory_b, 'missing_signature': sorted(set(missing_signature['reference']))}}
    complete = code_complete and signature_complete and types_complete and instructions['complete']
    if not complete:
        warnings.append('Comparison evidence is incomplete; absence of differences is not equality')
    warnings.append('Preview only: no changes were applied; textual C diff is not native CodeDiffPlugin analysis')
    warnings.append('Native instruction listing sequence alignment is not CodeDiffPlugin correlation or proof of semantic equivalence; raw relocated operands/bytes remain differences')
    preview = [dict(change, kind='signature', complete=signature_complete) for change in signature_changes]
    preview.extend((dict(change, kind='type', change_kind=change['kind'], complete=types_complete) for change in type_differences))

    def identity(snapshot):
        return {'program': deepcopy(snapshot['program']), 'function': {key: deepcopy(snapshot['function'].get(key)) for key in ('name', 'address')}, 'modification': snapshot.get('modification')}
    reference_identity = identity(inspected)
    reference_identity.update({key: deepcopy(reference.get(key)) for key in ('profile', 'path', 'version')})
    return {'match_id': match_id, 'selected_match': deepcopy(selected), 'identity_verified': True, 'complete': complete, 'source': identity(target), 'target_reference': reference_identity, 'comparison': {'code': code, 'instructions': instructions, 'signature': signature, 'types': type_comparison, 'evidence': evidence}, 'preview': preview, 'warnings': warnings, 'applied': False}

def _core_bsim_render_comparison(result):
    """Render the shared human surface without I/O or snapshot duplication."""
    comparison = result['comparison']
    lines = [f"BSim selected match: {result['match_id']}", 'Identity verified: ' + ('yes' if result.get('identity_verified') is True else 'NO'), 'Evidence: ' + ('COMPLETE' if result.get('complete') is True else 'INCOMPLETE - absence of differences is not equality'), 'No changes applied. Proposed changes only; no claim of safe applicability.']
    for label, section in (('Code (textual unified C)', 'code'), ('Instructions (native listing sequence)', 'instructions'), ('Signature', 'signature'), ('Referenced types', 'types')):
        lines.append(f"{label}: {comparison[section]['status']}")
    reference = result.get('target_reference', {})
    lines.append('Reference: ' + json.dumps({field: reference.get(field) for field in ('profile', 'path', 'version')}, sort_keys=True, ensure_ascii=False))
    lines.append('Proposed changes (current target -> reference):')
    if not result.get('preview'):
        lines.append('  None observed' + ('' if result.get('complete') else ' in available evidence'))
    for change in result.get('preview', []):
        suffix = '' if change.get('complete') is True else ' [INCOMPLETE evidence]'
        lines.append(f"  [{change['kind']}] {change['field']}{suffix}")
        for field in ('before', 'after'):
            lines.append(f'    {field}: ' + json.dumps(change.get(field), sort_keys=True, ensure_ascii=False))
    conflicts = comparison['types'].get('conflicts', [])
    if conflicts:
        lines.append('Unresolved type conflicts:')
        lines.extend(('  ' + json.dumps(conflict, sort_keys=True, ensure_ascii=False) for conflict in conflicts))
    lines.append('Warnings:')
    lines.extend(('  - ' + warning for warning in result.get('warnings', [])))
    instructions = comparison['instructions']
    lines.append('Native instruction listing sequence alignment (current target -> reference):')
    lines.append('  Complete: ' + ('yes' if instructions['complete'] else 'NO'))
    lines.append('  Summary: ' + json.dumps(instructions['summary'], sort_keys=True))
    if instructions.get('reason'):
        lines.append('  Reason: ' + instructions['reason'])
    for side in ('source', 'reference'):
        evidence = comparison['evidence'][side]['instructions']
        if evidence['reasons']:
            lines.append(f'  {side} reasons: ' + ', '.join(evidence['reasons']))
        if evidence['error'] is not None:
            lines.append(f'  {side} native error: ' + json.dumps(evidence['error'], ensure_ascii=False))

    def listing(row):
        if row is None:
            return '(none)'
        return row['address'] + ' [' + row['bytes'] + '] ' + row['mnemonic'] + ' ' + json.dumps(row['operands'], ensure_ascii=False) + ' operand_types=' + json.dumps(row['operand_types']) + ' length=' + str(row['length'])
    for row in instructions['rows']:
        source_text = '(unobserved)' if row.get('unobserved') == 'source' else listing(row['source'])
        reference_text = '(unobserved)' if row.get('unobserved') == 'reference' else listing(row['reference'])
        lines.append(f"  [{row['status']}] " + source_text + ' -> ' + reference_text)
    if not instructions['rows']:
        lines.append('  No aligned rows: instruction evidence unavailable or not comparable')
    lines.append('Textual unified C diff (not native CodeDiffPlugin analysis):')
    diff = comparison['code'].get('unified_diff')
    if diff:
        lines.append(diff.rstrip('\n'))
    elif diff is None:
        lines.append('  Unavailable: code evidence missing')
    else:
        lines.append('  No textual differences observed' + ('' if comparison['code'].get('complete') else ' in incomplete code evidence'))
    return '\n'.join(lines) + '\n'
# <<< end generated from ghydra/core/bsim_compare.py


# >>> generated from ghydra/core/raw_import.py (46d90ffad7031f0c) — edit the core, then run scripts/gen_core.py
def _core_normalize_raw_import(raw=False, language_id=None, image_base=None, compiler_spec=None):
    """Return canonical raw options, or an empty mapping for automatic import.

    Image bases accept unsigned decimal or explicitly prefixed hexadecimal.
    IDs are native Ghidra IDs, not command fragments; internal spaces are valid.
    """
    if type(raw) is not bool:
        raise ValueError('raw must be a boolean')
    if not raw:
        if any((value is not None for value in (language_id, image_base, compiler_spec))):
            raise ValueError('language_id, image_base and compiler_spec require raw=True')
        return {}
    for name, value in (('language_id', language_id), ('compiler_spec', compiler_spec)):
        if name == 'compiler_spec' and value in (None, ''):
            continue
        if not isinstance(value, str) or not value.strip() or value != value.strip() or value.startswith('-') or any((ord(char) < 32 or 127 <= ord(char) <= 159 or (char.isspace() and char != ' ') for char in value)):
            raise ValueError(f'{name} must be a nonblank native ID without controls or leading options')
    if not isinstance(language_id, str):
        raise ValueError('language_id must be a full native language ID')
    parts = language_id.split(':')
    if len(parts) != 4 or not all((part.strip() for part in parts)) or (not parts[2].isascii()) or (not parts[2].isdigit()) or (int(parts[2]) < 1):
        raise ValueError('language_id must be a full native processor:endian:bits:variant ID')
    if not isinstance(image_base, str) or not image_base:
        raise ValueError('raw import requires an unsigned image_base')
    hexadecimal = image_base.startswith(('0x', '0X'))
    digits = image_base[2:] if hexadecimal else image_base
    allowed = '0123456789abcdefABCDEF' if hexadecimal else '0123456789'
    if not digits or any((char not in allowed for char in digits)):
        raise ValueError('image_base must be unsigned decimal or 0x-prefixed hexadecimal')
    base = int(digits, 16 if hexadecimal else 10)
    if base > 18446744073709551615:
        raise ValueError('image_base must fit in an unsigned 64-bit address')
    return {'raw': True, 'language_id': language_id, 'image_base': hex(base), 'compiler_spec': compiler_spec or ''}

def _core_raw_import_arguments(options):
    """Build native BinaryLoader arguments and the fixed mapping validator.

    Ghidra 12.1.2 support/analyzeHeadlessREADME.md, example 18 documents
    BinaryLoader and -loader-baseAddr; -processor and -cspec use native IDs.
    The trusted pre-analysis script validates native address width and mapping
    without changing memory or the program image base.
    """
    options = _core_normalize_raw_import(**options)
    if not options:
        return []
    arguments = ['-loader', 'BinaryLoader', '-processor', options['language_id'], '-loader-baseAddr', options['image_base']]
    if options['compiler_spec']:
        arguments += ['-cspec', options['compiler_spec']]
    arguments += ['-preScript', 'GhydraRawImport.java', options['image_base']]
    return arguments
# <<< end generated from ghydra/core/raw_import.py


# >>> generated from ghydra/core/ida_sync.py (eb399e3d3c50b9ab) — edit the core, then run scripts/gen_core.py
_CORE_IDA_SYNC_DIRECTIONS = ('ghidra-to-ida', 'ida-to-ghidra')

_CORE_IDA_MAX_EXPORT_STEM_LEN = 120

_CORE_IDA_WINDOWS_RESERVED_STEMS = ('con', 'prn', 'aux', 'nul', 'com1', 'com2', 'com3', 'com4', 'com5', 'com6', 'com7', 'com8', 'com9', 'lpt1', 'lpt2', 'lpt3', 'lpt4', 'lpt5', 'lpt6', 'lpt7', 'lpt8', 'lpt9')

_CORE_IDA_GENERIC_NAME_RE = re.compile('^(?:FUN_|sub_|LAB_|loc_|j_sub_|nullsub_)[0-9a-fA-F]+$', re.IGNORECASE)

_CORE_IDA_PATH_DRIVE_RE = re.compile('^[A-Za-z]:')

_CORE_IDALIB_EXPORT_SCRIPT = '\nimport hashlib, json, os, re, sys\ntarget, out_dir, funcs_json, max_fns, include_disasm = sys.argv[1:6]\nclaim_token = sys.argv[6] if len(sys.argv) > 6 else ""\n\ndef _atomically_write_text(dest_path, content):\n    if os.path.islink(dest_path):\n        raise OSError(f"Refusing to overwrite symlink {dest_path}")\n    tmp_path = f"{dest_path}.tmp.{os.getpid()}"\n    try:\n        with open(tmp_path, "w", encoding="utf-8") as fh:\n            fh.write(content)\n        os.replace(tmp_path, dest_path)\n    except Exception:\n        try:\n            if os.path.lexists(tmp_path):\n                os.remove(tmp_path)\n        except OSError:\n            pass\n        raise\n\ndef _record_attempt(filename):\n    try:\n        with open(os.path.join(out_dir, ".ghydra_attempt"), "a", encoding="utf-8") as fh:\n            fh.write(filename + "\\n")\n    except OSError:\n        pass\n\ndef _verify_claim(record_worker=False):\n    if not claim_token:\n        return\n    marker_path = os.path.join(out_dir, ".streaming")\n    lock_path = os.path.join(out_dir, ".streaming.lock")\n    os.makedirs(out_dir, exist_ok=True)\n    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)\n    locked = False\n    try:\n        if os.name == "nt":\n            import msvcrt\n            if os.fstat(fd).st_size == 0:\n                os.write(fd, b"\\0")\n            os.lseek(fd, 0, os.SEEK_SET)\n            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)\n        else:\n            import fcntl\n            fcntl.flock(fd, fcntl.LOCK_EX)\n        locked = True\n        with open(marker_path, "r", encoding="utf-8") as mf:\n            raw = json.load(mf)\n        if not isinstance(raw, dict) or raw.get("token") != claim_token:\n            sys.stderr.write("CLAIM_LOST: streaming claim replaced\\n")\n            sys.exit(14)\n        if record_worker and raw.get("worker_pid") != os.getpid():\n            raw["worker_pid"] = os.getpid()\n            tmp_marker = marker_path + f".tmp.{os.getpid()}"\n            with open(tmp_marker, "w", encoding="utf-8") as mf:\n                json.dump(raw, mf)\n                mf.write("\\n")\n            os.replace(tmp_marker, marker_path)\n    except SystemExit:\n        raise\n    except Exception:\n        sys.stderr.write("CLAIM_LOST: unable to verify streaming claim\\n")\n        sys.exit(14)\n    finally:\n        if locked:\n            try:\n                if os.name == "nt":\n                    import msvcrt\n                    os.lseek(fd, 0, os.SEEK_SET)\n                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)\n                else:\n                    import fcntl\n                    fcntl.flock(fd, fcntl.LOCK_UN)\n            except OSError:\n                pass\n        try:\n            os.close(fd)\n        except OSError:\n            pass\n\n_verify_claim(record_worker=True)\nwanted = [str(f).strip() for f in json.loads(funcs_json) if str(f).strip()]\nwanted_set = set(wanted)\nwanted_lower = {w.lower() for w in wanted}\nmax_count = int(max_fns)\nwant_asm = include_disasm == "1"\ntry:\n    import idapro\nexcept ImportError as exc:\n    sys.stderr.write("MISSING_IDAPRO: " + str(exc) + "\\n")\n    sys.exit(12)\n\nrc = idapro.open_database(target, run_auto_analysis=True)\nif rc:\n    sys.stderr.write(f"OPEN_FAILED ({rc}): {target}\\n")\n    sys.exit(13)\n\ntry:\n    import idaapi, idautils, ida_funcs, ida_hexrays, ida_lines, ida_nalt\n    idaapi.auto_wait()\n    has_hexrays = bool(ida_hexrays.init_hexrays_plugin())\n    md5_hex = ""\n    ida_base_hex = ""\n    try:\n        ida_base_hex = hex(int(idaapi.get_imagebase()))\n    except Exception:\n        ida_base_hex = ""\n    try:\n        raw_md5 = ida_nalt.retrieve_input_file_md5()\n        if isinstance(raw_md5, (bytes, bytearray)):\n            md5_hex = raw_md5.hex().lower()\n        else:\n            md5_hex = str(raw_md5 or "").strip().lower()\n        if md5_hex:\n            _atomically_write_text(os.path.join(out_dir, ".idalib_md5"), md5_hex)\n    except Exception:\n        pass\n    all_eas = list(idautils.Functions())\n    total_functions = len(all_eas)\n    selected_entries = []\n    if wanted:\n        all_entries = [(ea, ida_funcs.get_func_name(ea) or hex(ea), hex(ea)) for ea in all_eas]\n        seen_eas = set()\n        exact_targets = set()\n        for target in wanted:\n            t_low = target.lower()\n            t_ea = None\n            if t_low.startswith("0x"):\n                try:\n                    t_ea = int(target, 16)\n                except ValueError:\n                    t_ea = None\n            exact_hits = [item for item in all_entries if item[1] == target]\n            if not exact_hits:\n                exact_hits = [\n                    item for item in all_entries\n                    if item[2].lower() == t_low or (t_ea is not None and item[0] == t_ea)\n                ]\n            if exact_hits:\n                exact_targets.add(target)\n                for item in exact_hits:\n                    if item[0] not in seen_eas:\n                        seen_eas.add(item[0])\n                        selected_entries.append(item)\n        for target in wanted:\n            if target in exact_targets:\n                continue\n            t_low = target.lower()\n            ci_hits = [item for item in all_entries if item[1].lower() == t_low]\n            if len(ci_hits) == 1 and ci_hits[0][0] not in seen_eas:\n                seen_eas.add(ci_hits[0][0])\n                selected_entries.append(ci_hits[0])\n        if max_count >= 0:\n            selected_entries = selected_entries[:max_count]\n    else:\n        for ea in all_eas:\n            if max_count >= 0 and len(selected_entries) >= max_count:\n                break\n            selected_entries.append((ea, ida_funcs.get_func_name(ea) or hex(ea), hex(ea)))\n\n    reserved_stems = (\n        "con", "prn", "aux", "nul",\n        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",\n        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",\n    )\n    records = []\n    failed = 0\n    seen_slugs = set()\n    try:\n        for _existing in os.listdir(out_dir):\n            _low = _existing.lower()\n            if _low.endswith(".asm"):\n                seen_slugs.add(_low[:-4])\n            elif _low.endswith(".c"):\n                seen_slugs.add(_low[:-2])\n    except OSError:\n        pass\n    _verify_claim()\n    for ea, name, addr_hex in selected_entries:\n        max_stem = 120\n        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "")).strip("._-")\n        if not cleaned or cleaned in (".", ".."):\n            cleaned = f"fn_{ea:x}"\n        if cleaned.split(".", 1)[0].lower() in reserved_stems:\n            cleaned = f"fn_{cleaned}"\n        if len(cleaned) > max_stem:\n            digest8 = hashlib.sha256(name.encode("utf-8", errors="replace")).hexdigest()[:8]\n            prefix = cleaned[:max_stem - 9].rstrip("._-") or "fn"\n            cleaned = f"{prefix}_{digest8}"\n        base_slug = cleaned\n\n        def _with_suffix(stem, suffix):\n            room = max(1, max_stem - len(suffix))\n            head = stem[:room].rstrip("._-") or "fn"\n            return f"{head}{suffix}"\n\n        slug = base_slug\n        if slug.lower() in seen_slugs:\n            slug = _with_suffix(base_slug, f"_{ea:x}")\n            suffix_idx = 1\n            while slug.lower() in seen_slugs:\n                slug = _with_suffix(base_slug, f"_{suffix_idx}")\n                suffix_idx += 1\n        seen_slugs.add(slug.lower())\n        c_file = f"{slug}.c"\n        asm_file = f"{slug}.asm"\n        c_ok = False\n        if has_hexrays:\n            try:\n                cfunc = ida_hexrays.decompile(ea)\n                if cfunc:\n                    _record_attempt(c_file)\n                    _atomically_write_text(os.path.join(out_dir, c_file), str(cfunc) + "\\n")\n                    c_ok = True\n            except Exception:\n                c_ok = False\n        asm_ok = False\n        if want_asm:\n            try:\n                lines = []\n                for item_ea in idautils.FuncItems(ea):\n                    dis = ida_lines.tag_remove(idaapi.generate_disasm_line(item_ea, 0) or "")\n                    lines.append(f"{hex(item_ea)}: {dis}")\n                if lines:\n                    _record_attempt(asm_file)\n                    _atomically_write_text(os.path.join(out_dir, asm_file), "\\n".join(lines) + "\\n")\n                    asm_ok = True\n            except Exception:\n                asm_ok = False\n        if not c_ok or (want_asm and not asm_ok):\n            failed += 1\n        records.append({\n            "addr": addr_hex,\n            "name": name,\n            "slug": slug,\n            "file_c": c_file if c_ok else None,\n            "file_asm": asm_file if asm_ok else None,\n        })\n    _verify_claim()\n    _atomically_write_text(\n        os.path.join(out_dir, "index.jsonl"),\n        "".join(json.dumps(rec) + "\\n" for rec in records),\n    )\n    complete = (not wanted_lower) and (len(records) >= total_functions)\n    try:\n        _atomically_write_text(\n            os.path.join(out_dir, ".idalib_meta.json"),\n            json.dumps({\n                "md5": md5_hex,\n                "image_base": ida_base_hex or None,\n                "total_functions": total_functions,\n                "complete": complete,\n            }),\n        )\n    except Exception:\n        pass\nfinally:\n    idapro.close_database(save=False)\n'

def _core_ida_is_generic_name(name):
    """Return True if *name* is empty or an auto-generated placeholder name."""
    text = str(name or '').strip()
    if not text:
        return True
    return bool(_CORE_IDA_GENERIC_NAME_RE.match(text))

def _core_ida_safe_function_slug(name, addr='', max_len=_CORE_IDA_MAX_EXPORT_STEM_LEN):
    """Sanitize and bound a function name into a safe single-segment filename stem."""
    limit = max(16, int(max_len))
    raw_name = str(name or '').strip()
    cleaned = re.sub('[^A-Za-z0-9._-]+', '_', raw_name).strip('._-')
    if not cleaned or cleaned in ('.', '..'):
        addr_clean = re.sub('[^A-Za-z0-9_]+', '_', str(addr or '0').strip()) or '0'
        cleaned = f'fn_{addr_clean}'
    if cleaned.split('.', 1)[0].lower() in _CORE_IDA_WINDOWS_RESERVED_STEMS:
        cleaned = f'fn_{cleaned}'
    if len(cleaned) > limit:
        digest8 = hashlib.sha256((raw_name or cleaned).encode('utf-8', errors='replace')).hexdigest()[:8]
        prefix = cleaned[:limit - 9].rstrip('._-') or 'fn'
        cleaned = f'{prefix}_{digest8}'
    return cleaned

def _core_ida_existing_export_stems(filenames):
    """Lowercase stems of existing ``.c``/``.asm`` filenames.

    Seeding slug allocation with these keeps a new export from overwriting any
    file already on disk — including unowned user files and orphaned artifacts
    of a crashed attempt that no index lists.
    """
    stems: set = set()
    for name in filenames or ():
        low = str(name).lower()
        if low.endswith('.asm'):
            stems.add(low[:-4])
        elif low.endswith('.c'):
            stems.add(low[:-2])
    return stems

def _core_ida_allocate_unique_slug(name, addr, seen_slugs, max_len=_CORE_IDA_MAX_EXPORT_STEM_LEN):
    """Allocate a case-insensitively unique, length-bounded filename stem and record it."""
    limit = max(16, int(max_len))
    base = _core_ida_safe_function_slug(name, addr, max_len=limit)

    def _with_suffix(stem, suffix):
        room = max(1, limit - len(suffix))
        head = stem[:room].rstrip('._-') or 'fn'
        return f'{head}{suffix}'
    candidate = base
    if candidate.lower() in seen_slugs:
        addr_suffix = re.sub('[^0-9a-fA-F]+', '', str(addr or ''))[:24]
        if addr_suffix:
            candidate = _with_suffix(base, f'_{addr_suffix}')
        counter = 1
        while candidate.lower() in seen_slugs:
            candidate = _with_suffix(base, f'_{counter}')
            counter += 1
    seen_slugs.add(candidate.lower())
    return candidate

_CORE_IDA_NON_IMAGE_SPACES = frozenset({'external', 'other', 'stack', 'register', 'const', 'tbd', 'unique', 'join', 'hash', 'extern', 'abs'})

def _core_ida_is_image_address_space(space, base_space=None):
    """Return True if *space* belongs to the main image address space rather than an overlay or external space."""
    if space is None:
        return True
    cleaned = str(space).strip()
    if not cleaned or '::' in cleaned:
        return False
    low = cleaned.lower()
    if low in _CORE_IDA_NON_IMAGE_SPACES:
        return False
    if base_space is not None:
        b_clean = str(base_space).strip()
        if not b_clean or '::' in b_clean or b_clean.lower() in _CORE_IDA_NON_IMAGE_SPACES:
            return False
        return low == b_clean.lower()
    return low == 'ram'

def _core_ida_parse_ea_with_space(value):
    """Parse an image or spaced address into ``(space, offset)``, rejecting negative or malformed values."""
    if isinstance(value, bool):
        return (None, None)
    if isinstance(value, int):
        return (None, value) if value >= 0 else (None, None)
    text = str(value or '').strip()
    if not text:
        return (None, None)
    space: Optional[str] = None
    if '::' in text:
        sp, rest = text.split('::', 1)
        space = f'{sp.strip()}::' if sp.strip() else '::'
        text = rest.strip()
    elif ':' in text:
        sp, rest = text.split(':', 1)
        space = sp.strip()
        text = rest.strip()
    if not text or text.startswith(('-', '+')) or '_' in text or any((c.isspace() for c in text)):
        return (space, None)
    low = text.lower()
    if low.startswith(('0b', '0o')):
        return (space, None)
    if low.startswith('0x'):
        hex_part = text[2:]
        if not hex_part or not re.fullmatch('[0-9a-fA-F]+', hex_part):
            return (space, None)
        return (space, int(hex_part, 16))
    if re.fullmatch('[0-9a-fA-F]+', text):
        return (space, int(text, 16))
    return (space, None)

def _core_ida_parse_ea(value):
    """Parse an integer, ``0x`` hex string, plain hex string, or ``ram:00401000``."""
    space, offset = _core_ida_parse_ea_with_space(value)
    if offset is None or offset < 0 or (not _core_ida_is_image_address_space(space)):
        return None
    return offset

def _core_ida_is_valid_md5(value):
    """Return lowercase 32-char non-zero hex MD5 digest if valid, else empty string."""
    clean = str(value or '').strip().lower()
    if len(clean) != 32 or not re.fullmatch('[0-9a-f]+', clean) or set(clean) == {'0'}:
        return ''
    return clean

def _core_ida_normalize_binary_path(path):
    """Normalize Windows and POSIX executable paths consistently across platforms."""
    raw_text = str(path or '').strip()
    if not raw_text:
        return ''
    text = raw_text.replace('\\', '/')
    text = re.sub('^/+([A-Za-z]:)', '\\1', text)
    prefix = '//' if text.startswith('//') and (not text.startswith('///')) else ''
    windows = bool(_CORE_IDA_PATH_DRIVE_RE.match(text)) or '\\' in raw_text or bool(prefix)
    body = text[2:] if prefix else text
    body = re.sub('/+', '/', body)
    if len(body) > 1:
        body = body.rstrip('/')
    normalized = prefix + body
    return normalized.lower() if windows else normalized

def _core_ida_format_endpoint_url(host, port, *, scheme='http', path='/mcp'):
    """Build a canonical URL from *host* and *port*, bracketing bare IPv6 literals."""
    if isinstance(port, bool):
        raise ValueError('Port cannot be boolean.')
    port_num = int(port)
    if not 1 <= port_num <= 65535:
        raise ValueError(f'Invalid port {port_num}; expected 1-65535.')
    cleaned = str(host or '').strip()
    if not cleaned or any((ch in cleaned for ch in ('/', '\\', '?', '#', '@'))) or any((ord(c) <= 32 or ord(c) == 127 for c in cleaned)):
        raise ValueError(f'Invalid IDA host {host!r}.')
    if cleaned.startswith('[') and cleaned.endswith(']'):
        cleaned = cleaned[1:-1]
    if not cleaned or any((ch in cleaned for ch in ('[', ']'))):
        raise ValueError(f'Invalid IDA host {host!r}.')
    authority_host = f'[{cleaned}]' if ':' in cleaned else cleaned
    return f'{scheme}://{authority_host}:{port_num}{path}'

def _core_ida_verify_binary_identity(ghidra_info, ida_metadata, ida_health=None):
    """Verify binary identity between Ghidra and IDA by hashes or full normalized path."""
    health = dict(ida_health or {})
    meta = dict(ida_metadata or {})
    ghidra = dict(ghidra_info or {})

    def _first(mapping, *keys):
        for key in keys:
            val = mapping.get(key)
            if val not in (None, ''):
                return val
        return None

    def _valid_hash(raw, expected_len):
        clean = str(raw or '').strip().lower()
        if len(clean) != expected_len or not re.fullmatch('[0-9a-f]+', clean):
            return ''
        if set(clean) == {'0'}:
            return ''
        return clean

    def _hash_match(g_hash, i_hash, expected_len):
        g_clean = _valid_hash(g_hash, expected_len)
        i_clean = _valid_hash(i_hash, expected_len)
        if g_clean and i_clean:
            return g_clean == i_clean
        return None
    md5_check = _hash_match(_first(ghidra, 'md5', 'executableMD5', 'executableMd5'), _first(meta, 'md5'), 32)
    sha256_check = _hash_match(_first(ghidra, 'sha256', 'executableSHA256', 'executableSha256'), _first(meta, 'sha256'), 64)
    if md5_check is False or sha256_check is False:
        return {'ok': False, 'code': 'IDA_NOT_SAME_BINARY', 'message': 'IDA binary hash does not match the active Ghidra program.'}

    def _is_full_path(norm):
        return bool(norm) and (norm.startswith('/') or bool(_CORE_IDA_PATH_DRIVE_RE.match(norm)))
    matched_by = ''
    if md5_check is True:
        matched_by = 'md5'
    elif sha256_check is True:
        matched_by = 'sha256'
    else:
        g_path = _first(ghidra, 'executablePath', 'executable_path', 'location', 'path')
        i_path = _first(meta, 'path') or _first(health, 'input_path')
        g_norm = _core_ida_normalize_binary_path(g_path) if g_path else ''
        i_norm = _core_ida_normalize_binary_path(i_path) if i_path else ''
        if not (_is_full_path(g_norm) and _is_full_path(i_norm)) or g_norm != i_norm:
            return {'ok': False, 'code': 'IDA_NOT_SAME_BINARY', 'message': f"IDA binary ({i_path or 'unknown'}) does not match active Ghidra program ({g_path or 'unknown'})."}
        matched_by = 'path'
    g_base_raw = _first(ghidra, 'imageBase', 'image_base')
    i_base_raw = _first(meta, 'base')
    if i_base_raw is None:
        i_base_raw = _first(health, 'imagebase')
    if g_base_raw is None or i_base_raw is None:
        return {'ok': False, 'code': 'IDA_ERROR', 'message': 'Missing image base on Ghidra or IDA metadata; cannot correlate addresses.'}
    g_space, g_base = _core_ida_parse_ea_with_space(g_base_raw)
    i_space, i_base = _core_ida_parse_ea_with_space(i_base_raw)
    if g_base is None or i_base is None or g_base < 0 or (i_base < 0) or (g_space is not None and (not g_space or '::' in g_space or g_space.lower() in _CORE_IDA_NON_IMAGE_SPACES)) or (i_space is not None and (not i_space or '::' in i_space or i_space.lower() in _CORE_IDA_NON_IMAGE_SPACES)):
        return {'ok': False, 'code': 'IDA_ERROR', 'message': 'Invalid image base on Ghidra or IDA metadata; cannot correlate addresses.'}
    return {'ok': True, 'matched_by': matched_by, 'ghidra_base': g_base, 'ida_base': i_base, 'ghidra_base_space': g_space, 'ida_base_space': i_space}

def _core_ida_render_export_readme(source_binary, md5, backend, records, failed):
    """Render Markdown summary table for a completed IDA export bundle."""
    base_name = str(source_binary or '').replace('\\', '/').rsplit('/', 1)[-1] or 'database'
    lines = [f'# IDA Export — {base_name}', '', f'- Binary: `{source_binary}`', f"- MD5: `{md5 or 'unknown'}`", f'- Backend: `{backend}`', f'- Exported functions: `{len(records)}` (failed decompile: `{failed}`)', '', '| Address | Name | C | ASM |', '| --- | --- | --- | --- |']
    for rec in records[:200]:
        lines.append(f"| `{rec.get('addr')}` | `{rec.get('name')}` | `{rec.get('file_c') or '-'}` | `{rec.get('file_asm') or '-'}` |")
    return '\n'.join(lines) + '\n'

def _core_ida_tally_ida_mutations(kind, payload, expected, *, truncated=False):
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
    is_truncated = bool(truncated) or (isinstance(payload, dict) and bool(payload.get('truncated')))

    def _unwrap(data):
        if isinstance(data, list):
            return ([i for i in data if isinstance(i, dict)], False)
        if isinstance(data, dict):
            nested_trunc = bool(data.get('truncated'))
            for key in ('result', 'data'):
                val = data.get(key)
                if isinstance(val, list):
                    return ([i for i in val if isinstance(i, dict)], nested_trunc)
                if isinstance(val, dict):
                    val_trunc = nested_trunc or bool(val.get('truncated'))
                    inner = val.get('data') if isinstance(val.get('data'), list) else val.get('result')
                    if isinstance(inner, list):
                        return ([i for i in inner if isinstance(i, dict)], val_trunc)
        return ([], False)
    if kind == 'rename':
        data = payload if isinstance(payload, dict) else {}
        if 'func' not in data and 'summary' not in data and isinstance(data.get('result'), dict):
            data = data['result']
            is_truncated = is_truncated or bool(data.get('truncated'))
        entries = data.get('func') if isinstance(data.get('func'), list) else []
        dict_entries = [e for e in entries if isinstance(e, dict)]
        summary = data.get('summary') if isinstance(data.get('summary'), dict) else {}
        failed_raw = summary.get('failed')
        summary_failed = None
        if failed_raw is not None and (not isinstance(failed_raw, bool)):
            try:
                summary_failed = max(0, int(failed_raw))
            except (TypeError, ValueError):
                summary_failed = None
        ok_raw = summary.get('ok')
        summary_ok = None
        if ok_raw is not None and (not isinstance(ok_raw, bool)):
            try:
                summary_ok = max(0, int(ok_raw))
            except (TypeError, ValueError):
                summary_ok = None
        item_ok = 0
        item_fail = 0
        for entry in dict_entries:
            outcomes.append(entry)
            if entry.get('error') or entry.get('ok') is False:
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
            if exp > 0 and applied + failed > exp:
                applied = max(0, exp - failed)
            elif exp > 0 and applied + failed < exp:
                failed += exp - (applied + failed)
            if failed > item_fail:
                outcomes.append({'addr': '?', 'ok': False, 'error': f'Mutation response truncated; {failed - item_fail} rename failure(s) or unverified item(s) omitted from preview' if is_truncated else f'Mutation response omitted {failed - item_fail} rename failure(s) from item entries'})
            return (outcomes, applied, failed)
        if summary_ok is not None or summary_failed is not None:
            failed = summary_failed or 0
            if summary_ok is not None:
                applied = summary_ok
            else:
                applied = 0 if is_truncated else max(0, exp - failed)
            if exp > 0 and applied + failed < exp:
                failed += exp - (applied + failed)
            if exp > 0 and applied + failed > exp:
                applied = max(0, exp - failed)
            if failed > 0:
                outcomes.append({'addr': '?', 'ok': False, 'error': f'Mutation response truncated; {failed} rename failure(s) or unverified item(s) omitted from preview' if is_truncated else f'Mutation summary reported {failed} rename failure(s) or unverified item(s)'})
            return (outcomes, applied, failed)
        explicit_empty_rename = isinstance(data.get('func'), list) and len(data.get('func') or []) == 0 or (isinstance(payload, list) and len(payload) == 0)
        if is_truncated or (explicit_empty_rename and exp > 0):
            if exp > 0:
                outcomes.append({'addr': '?', 'ok': False, 'error': f'Mutation response truncated; {exp} rename outcome(s) unverified' if is_truncated else f'Mutation response returned an empty batch; {exp} rename outcome(s) unverified'})
            return (outcomes, 0, exp)
        return (outcomes, exp, 0)
    entries, nested_trunc = _unwrap(payload)
    is_truncated = is_truncated or nested_trunc
    if entries:
        for entry in entries:
            outcomes.append(entry)
            if entry.get('error') or entry.get('ok') is False:
                failed += 1
            else:
                applied += 1
        if applied + failed < exp:
            unresolved = exp - (applied + failed)
            failed += unresolved
            outcomes.append({'addr': '?', 'ok': False, 'error': f'Mutation response truncated; {unresolved} {kind} outcome(s) unverified' if is_truncated else f'Mutation response incomplete; {unresolved} {kind} outcome(s) missing'})
        return (outcomes, applied, failed)
    raw_res_obj = payload.get('result') if isinstance(payload, dict) else None
    explicit_empty_list = isinstance(payload, list) or (isinstance(payload, dict) and (isinstance(raw_res_obj, list) or isinstance(payload.get('data'), list) or (isinstance(raw_res_obj, dict) and (isinstance(raw_res_obj.get('data'), list) or isinstance(raw_res_obj.get('result'), list)))))
    if is_truncated or (explicit_empty_list and exp > 0):
        if exp > 0:
            outcomes.append({'addr': '?', 'ok': False, 'error': f'Mutation response truncated; {exp} {kind} outcome(s) unverified' if is_truncated else f'Mutation response returned an empty batch; {exp} {kind} outcome(s) unverified'})
        return (outcomes, 0, exp)
    return (outcomes, exp, 0)

def _core_ida_matched_pairs(ghidra_functions, ida_functions, ghidra_base, ida_base):
    """Pair Ghidra and IDA function records aligned by identical image-space RVA."""
    g_base_space, g_base = _core_ida_parse_ea_with_space(ghidra_base)
    i_base_space, i_base = _core_ida_parse_ea_with_space(ida_base)
    if g_base is None or i_base is None or g_base < 0 or (i_base < 0) or (g_base_space is not None and (not g_base_space or '::' in g_base_space or g_base_space.lower() in _CORE_IDA_NON_IMAGE_SPACES)) or (i_base_space is not None and (not i_base_space or '::' in i_base_space or i_base_space.lower() in _CORE_IDA_NON_IMAGE_SPACES)):
        raise ValueError('Both ghidra_base and ida_base must be valid addresses.')
    g_by_rva: Dict[int, Dict[str, Any]] = {}
    g_dups: set = set()
    for item in ghidra_functions or []:
        if not isinstance(item, dict) or item.get('isExternal') is True:
            continue
        f_space, ea = _core_ida_parse_ea_with_space(item.get('address'))
        if ea is None or ea < 0 or (not _core_ida_is_image_address_space(f_space, g_base_space)):
            continue
        rva = ea - g_base
        if rva < 0 or i_base + rva < 0:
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
        raw_addr = item.get('addr') if item.get('addr') is not None else item.get('address')
        i_space, ea = _core_ida_parse_ea_with_space(raw_addr)
        if ea is None or ea < 0 or (not _core_ida_is_image_address_space(i_space, i_base_space)):
            continue
        rva = ea - i_base
        if rva < 0 or g_base + rva < 0:
            continue
        if rva in i_dups:
            continue
        if rva in i_by_rva:
            i_by_rva.pop(rva, None)
            i_dups.add(rva)
            continue
        i_by_rva[rva] = item

    def _fmt_addr(ea_val, space_name):
        if space_name and space_name.lower() != 'ram':
            return f'{space_name}:{ea_val:x}'
        return hex(ea_val)
    pairs: List[Dict[str, Any]] = []
    for rva in sorted(set(g_by_rva) & set(i_by_rva)):
        pairs.append({'rva': rva, 'ghidra_addr': _fmt_addr(g_base + rva, g_base_space), 'ida_addr': _fmt_addr(i_base + rva, i_base_space), 'ghidra': g_by_rva[rva], 'ida': i_by_rva[rva]})
    return pairs

def _core_ida_extract_disasm_entry_comment(payload):
    """Extract entry-point comment text from an ``ida-pro-mcp`` ``disasm`` response."""
    if not isinstance(payload, dict):
        return ''
    if 'comment' not in payload and 'asm' not in payload and ('lines' not in payload) and isinstance(payload.get('result'), dict):
        payload = payload['result']
    asm_obj = payload.get('asm')
    top_cmt = str(payload.get('comment') or '').strip()
    if top_cmt:
        return top_cmt
    if isinstance(asm_obj, dict):
        asm_cmt = str(asm_obj.get('comment') or '').strip()
        if asm_cmt:
            return asm_cmt
    if isinstance(asm_obj, dict) and asm_obj.get('lines') is not None:
        lines = asm_obj.get('lines')
    else:
        lines = payload.get('lines')
    if isinstance(lines, list) and lines:
        first = lines[0]
        if isinstance(first, dict):
            notes: List[str] = []
            seen_notes = set()
            single = str(first.get('comment') or '').strip()
            if single:
                seen_notes.add(single)
                notes.append(single)
            cmts = first.get('comments')
            if isinstance(cmts, str):
                cmts = [cmts]
            if isinstance(cmts, (list, tuple)):
                for item in cmts:
                    txt = str(item or '').strip()
                    if txt and txt not in seen_notes:
                        seen_notes.add(txt)
                        notes.append(txt)
            if notes:
                return '\n'.join(notes)
        elif isinstance(first, str) and ';' in first:
            inline_cmt = first.split(';', 1)[1].strip()
            if inline_cmt:
                return inline_cmt
    return ''

def _core_ida_next_disasm_offset(payload, current_offset):
    """Return the next disassembly instruction offset when paginated, else None."""
    if not isinstance(payload, dict):
        return None
    asm_obj = payload.get('asm') if isinstance(payload.get('asm'), dict) else {}
    cursor = payload.get('cursor')
    if not isinstance(cursor, dict) and isinstance(asm_obj.get('cursor'), dict):
        cursor = asm_obj.get('cursor')
    if isinstance(cursor, dict):
        if cursor.get('done') is True or cursor.get('cancelled') is True:
            return None
        nxt = cursor.get('next')
    else:
        nxt = None
    if nxt is None:
        nxt = payload.get('next_offset')
    if nxt is None:
        nxt = asm_obj.get('next_offset')
    if nxt is None or isinstance(nxt, bool):
        return None
    try:
        nxt_int = int(nxt)
    except (TypeError, ValueError):
        return None
    return nxt_int if nxt_int > int(current_offset) else None

def _core_ida_cursor_incomplete(payload, current_offset):
    """Return True when a page cursor reports cancellation, done=False, more=True without next, or a stalled next offset."""
    if not isinstance(payload, dict):
        return False
    asm_obj = payload.get('asm') if isinstance(payload.get('asm'), dict) else {}
    cursor = payload.get('cursor')
    if not isinstance(cursor, dict) and isinstance(asm_obj.get('cursor'), dict):
        cursor = asm_obj.get('cursor')
    if isinstance(cursor, dict):
        if cursor.get('cancelled') is True:
            return True
        if cursor.get('done') is True:
            return False
        if cursor.get('done') is False:
            return True
        if 'next' in cursor and cursor.get('next') is not None:
            raw_next = cursor.get('next')
            if isinstance(raw_next, bool):
                return True
            try:
                if int(raw_next) <= int(current_offset):
                    return True
            except (TypeError, ValueError):
                return True
            return False
        if cursor.get('more') is True:
            return True
    if payload.get('more') is True or asm_obj.get('more') is True:
        if _core_ida_next_disasm_offset(payload, current_offset) is None:
            return True
    raw_no = payload.get('next_offset')
    if raw_no is None:
        raw_no = asm_obj.get('next_offset')
    if raw_no is not None:
        if isinstance(raw_no, bool):
            return True
        try:
            if int(raw_no) <= int(current_offset):
                return True
        except (TypeError, ValueError):
            return True
    return False

def _core_ida_disasm_comment_hydration_incomplete(payload):
    """Return True when a ``disasm`` hydration payload cannot confirm whether an entry comment exists."""
    if not isinstance(payload, dict):
        return True
    if payload.get('truncated') or payload.get('error'):
        return True
    if 'comment' not in payload and 'asm' not in payload and ('lines' not in payload) and isinstance(payload.get('result'), dict):
        payload = payload['result']
        if payload.get('truncated') or payload.get('error'):
            return True
    asm_obj = payload.get('asm')
    if isinstance(asm_obj, dict):
        if asm_obj.get('truncated') or asm_obj.get('error'):
            return True
        asm_cursor = asm_obj.get('cursor')
        if isinstance(asm_cursor, dict) and asm_cursor.get('cancelled') is True:
            return True
    cursor = payload.get('cursor')
    if isinstance(cursor, dict) and cursor.get('cancelled') is True:
        return True
    if payload.get('comment') is not None and str(payload.get('comment') or '').strip():
        return False
    if isinstance(asm_obj, dict) and asm_obj.get('comment') is not None and str(asm_obj.get('comment') or '').strip():
        return False
    if isinstance(asm_obj, dict) and asm_obj.get('lines') is not None:
        lines = asm_obj.get('lines')
    else:
        lines = payload.get('lines')
    if isinstance(lines, list) and len(lines) > 0:
        first = lines[0]
        if isinstance(first, dict):
            return bool(first.get('error') or first.get('truncated'))
        if isinstance(first, str):
            return not bool(first.strip())
    return payload.get('comment') is None

def _core_ida_normalize_page_payload(payload, *, item_key='data'):
    """Normalize single-query ida-pro-mcp page envelopes to a single page dict."""

    def _is_page_dict(obj):
        if not isinstance(obj, dict):
            return False
        if isinstance(obj.get(item_key), list) or isinstance(obj.get('data'), list):
            return True
        if ('addr' not in obj and 'address' not in obj) and any((obj.get(k) is not None for k in ('next_offset', 'cursor', 'total', 'more', 'truncated'))):
            return True
        if obj.get('error') and 'addr' not in obj and ('address' not in obj) and ('name' not in obj):
            return True
        return False
    raw = payload
    outer_meta: Dict[str, Any] = {}
    if isinstance(raw, dict) and 'result' in raw and (item_key not in raw) and (not isinstance(raw.get('data'), list)):
        for key in ('error', 'truncated', 'cursor', 'next_offset', 'total', 'more', 'download_url'):
            if key in raw and raw[key] is not None:
                outer_meta[key] = raw[key]
        raw = raw.get('result')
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
        if key == 'truncated':
            if value:
                page['truncated'] = True
        elif key not in page or page.get(key) is None:
            page[key] = value
    return page

def _core_ida_export_session_matches(state, *, idb_path='', image_base=None):
    """Return True when a cached export belongs to the same IDB and image base.

    Two IDBs over one input binary share that binary's MD5 but describe different
    addresses. A bundle written before these fields existed has no recorded
    identity, so it is refused whenever the caller can supply one instead of
    being silently reused across databases.
    """
    if not isinstance(state, dict):
        return False
    want_idb = _core_ida_normalize_binary_path(idb_path)
    want_space, want_ea = _core_ida_parse_ea_with_space(image_base)
    rec_idb = _core_ida_normalize_binary_path(state.get('idb_path'))
    rec_space, rec_ea = _core_ida_parse_ea_with_space(state.get('image_base'))
    if want_idb or rec_idb:
        if want_idb != rec_idb:
            return False
    want_has_base = want_ea is not None or want_space is not None
    rec_has_base = rec_ea is not None or rec_space is not None
    if want_has_base or rec_has_base:
        if want_ea != rec_ea:
            return False
        want_sp_norm = '' if want_space is None or want_space.lower() == 'ram' else want_space.lower()
        rec_sp_norm = '' if rec_space is None or rec_space.lower() == 'ram' else rec_space.lower()
        if want_sp_norm != rec_sp_norm:
            return False
    return True

def _core_ida_export_covers(state, functions, *, max_functions=None, include_disasm=False):
    """Return True if an existing complete export satisfies *functions*, *max_functions*, and *include_disasm*."""
    if state.get('c_complete') is False:
        return False
    if include_disasm and (not bool(state.get('include_disasm', False))):
        return False
    wanted = [str(f).strip() for f in functions or [] if str(f).strip()]
    if wanted:
        available_names = {str(entry or '').strip() for entry in state.get('names') or [] if str(entry or '').strip()}
        available_addrs = set()
        for entry in state.get('addrs') or []:
            text = str(entry or '').strip()
            if not text:
                continue
            available_addrs.add(text.lower())
            ea = _core_ida_parse_ea(text)
            if ea is not None:
                available_addrs.add(hex(ea))
        for w in wanted:
            if w in available_names or w.lower() in available_addrs:
                continue
            w_ea = _core_ida_parse_ea(w) if w.lower().startswith('0x') or ':' in w else None
            if w_ea is not None and hex(w_ea) in available_addrs:
                continue
            return False
        return True
    if state.get('filtered'):
        return False
    if max_functions is None or isinstance(max_functions, bool):
        return bool(state.get('complete'))
    try:
        req_max = int(max_functions)
    except (TypeError, ValueError):
        return False
    if req_max < 0:
        return bool(state.get('complete'))
    if state.get('complete'):
        return True
    cached_max = state.get('max_functions')
    if cached_max is None or isinstance(cached_max, bool):
        return False
    cached_count = state.get('functions')
    if cached_count is None or isinstance(cached_count, bool):
        return False
    try:
        return int(cached_max) >= req_max and int(cached_count) >= req_max
    except (TypeError, ValueError):
        return False

def _core_ida_select_filtered_functions(candidates, wanted, limit):
    """Select up to *limit* matching functions, preferring exact names/addresses over case-insensitive fallbacks."""
    cap = max(0, int(limit))
    if cap == 0:
        return []
    targets = [str(w).strip() for w in wanted or [] if str(w).strip()]
    rows = [fn for fn in candidates or [] if isinstance(fn, dict)]
    if not targets:
        return rows[:cap]

    def _fn_key(fn):
        addr = str(fn.get('addr') or fn.get('address') or '').strip().lower()
        return addr or str(fn.get('name') or '').strip().lower()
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
        t_ea = _core_ida_parse_ea(target) if t_low.startswith('0x') or ':' in target else None
        exact_hits = [fn for fn in pool if str(fn.get('name') or '').strip() == target]
        if not exact_hits:
            for fn in pool:
                r_addr = str(fn.get('addr') or fn.get('address') or '').strip()
                if not r_addr:
                    continue
                if r_addr.lower() == t_low:
                    exact_hits.append(fn)
                    continue
                if t_ea is not None:
                    r_ea = _core_ida_parse_ea(r_addr)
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
        ci_hits = [fn for fn in pool if str(fn.get('name') or '').strip().lower() == t_low]
        if len(ci_hits) == 1:
            fn = ci_hits[0]
            key = _fn_key(fn)
            if not key or key not in seen_keys:
                if key:
                    seen_keys.add(key)
                selected.append(fn)
    return selected[:cap]

def _core_ida_resolve_export_record(records, query):
    """Resolve an export record preferring exact name/address before case-insensitive fallback."""
    wanted = str(query or '').strip()
    if not wanted:
        return (None, [])
    wanted_lower = wanted.lower()
    wanted_ea = _core_ida_parse_ea(wanted) if wanted_lower.startswith('0x') or ':' in wanted else None
    rows = [rec for rec in records or [] if isinstance(rec, dict)]
    exact_name = [rec for rec in rows if str(rec.get('name') or '') == wanted]
    if len(exact_name) == 1:
        return (exact_name[0], [])
    if len(exact_name) > 1:
        return (None, exact_name)
    exact_addr = []
    for rec in rows:
        r_addr = str(rec.get('addr') or '').strip()
        if not r_addr:
            continue
        if r_addr.lower() == wanted_lower:
            exact_addr.append(rec)
            continue
        if wanted_ea is not None:
            r_ea = _core_ida_parse_ea(r_addr)
            if r_ea is not None and r_ea == wanted_ea:
                exact_addr.append(rec)
    if len(exact_addr) == 1:
        return (exact_addr[0], [])
    if len(exact_addr) > 1:
        return (None, exact_addr)
    ci_name = [rec for rec in rows if str(rec.get('name') or '').lower() == wanted_lower]
    if len(ci_name) == 1:
        return (ci_name[0], [])
    if len(ci_name) > 1:
        return (None, ci_name)
    exact_slug = [rec for rec in rows if str(rec.get('slug') or '') == wanted]
    if len(exact_slug) == 1:
        return (exact_slug[0], [])
    if len(exact_slug) > 1:
        return (None, exact_slug)
    ci_slug = [rec for rec in rows if str(rec.get('slug') or '').lower() == wanted_lower]
    if len(ci_slug) == 1:
        return (ci_slug[0], [])
    if len(ci_slug) > 1:
        return (None, ci_slug)
    return (None, [])

def _core_ida_plan_sync(direction, ghidra_functions, ida_functions, ghidra_base, ida_base, *, include_comments=True, include_signatures=False, overwrite_named=False):
    """Build a non-mutating RVA-aligned rename, comment, and signature sync plan."""
    if direction not in _CORE_IDA_SYNC_DIRECTIONS:
        raise ValueError(f'Unsupported sync direction {direction!r}; expected one of {_CORE_IDA_SYNC_DIRECTIONS}.')
    g_base_space, g_base = _core_ida_parse_ea_with_space(ghidra_base)
    i_base_space, i_base = _core_ida_parse_ea_with_space(ida_base)
    if g_base is None or i_base is None or g_base < 0 or (i_base < 0) or (g_base_space is not None and (not g_base_space or '::' in g_base_space or g_base_space.lower() in _CORE_IDA_NON_IMAGE_SPACES)) or (i_base_space is not None and (not i_base_space or '::' in i_base_space or i_base_space.lower() in _CORE_IDA_NON_IMAGE_SPACES)):
        raise ValueError('Both ghidra_base and ida_base must be valid addresses.')
    pairs = _core_ida_matched_pairs(ghidra_functions, ida_functions, ghidra_base, ida_base)
    renames: List[Dict[str, Any]] = []
    comments: List[Dict[str, Any]] = []
    signatures: List[Dict[str, Any]] = []
    conflicts: List[Dict[str, Any]] = []
    for pair in pairs:
        rva = pair['rva']
        g_fn = pair['ghidra']
        i_fn = pair['ida']
        ghidra_addr = pair['ghidra_addr']
        ida_addr = pair['ida_addr']
        g_name = str(g_fn.get('name') or '').strip()
        i_name = str(i_fn.get('name') or '').strip()
        g_cmt = str(g_fn.get('comment') or g_fn.get('plateComment') or '').strip()
        i_cmt = str(i_fn.get('comment') or '').strip()
        g_sig = str(g_fn.get('signature') or '').strip()
        i_sig = str(i_fn.get('signature') or i_fn.get('prototype') or i_fn.get('type') or '').strip()
        g_cmt_unknown = bool(g_fn.get('_comment_unknown'))
        i_cmt_unknown = bool(i_fn.get('_comment_unknown'))
        g_sig_unknown = bool(g_fn.get('_signature_unknown'))
        i_sig_unknown = bool(i_fn.get('_signature_unknown'))
        if direction == 'ghidra-to-ida':
            src_name, dst_name = (g_name, i_name)
            src_cmt, dst_cmt = (g_cmt, i_cmt)
            src_sig, dst_sig = (g_sig, i_sig)
            dst_cmt_unknown, dst_sig_unknown = (i_cmt_unknown, i_sig_unknown)
            src_addr, dst_addr = (ghidra_addr, ida_addr)
        else:
            src_name, dst_name = (i_name, g_name)
            src_cmt, dst_cmt = (i_cmt, g_cmt)
            src_sig, dst_sig = (i_sig, g_sig)
            dst_cmt_unknown, dst_sig_unknown = (g_cmt_unknown, g_sig_unknown)
            src_addr, dst_addr = (ida_addr, ghidra_addr)
        if not _core_ida_is_generic_name(src_name) and src_name != dst_name:
            if overwrite_named or _core_ida_is_generic_name(dst_name):
                renames.append({'rva': hex(rva), 'source_addr': src_addr, 'target_addr': dst_addr, 'old_name': dst_name, 'new_name': src_name})
            else:
                conflicts.append({'kind': 'name', 'rva': hex(rva), 'ghidra_addr': ghidra_addr, 'ida_addr': ida_addr, 'ghidra_name': g_name, 'ida_name': i_name})
        if include_comments and src_cmt and (src_cmt != dst_cmt):
            if dst_cmt_unknown and (not overwrite_named):
                conflicts.append({'kind': 'comment', 'reason': 'destination_unhydrated', 'rva': hex(rva), 'ghidra_addr': ghidra_addr, 'ida_addr': ida_addr, 'ghidra_comment': g_cmt, 'ida_comment': i_cmt})
            elif overwrite_named or not dst_cmt:
                comments.append({'rva': hex(rva), 'source_addr': src_addr, 'target_addr': dst_addr, 'comment': src_cmt})
            else:
                conflicts.append({'kind': 'comment', 'rva': hex(rva), 'ghidra_addr': ghidra_addr, 'ida_addr': ida_addr, 'ghidra_comment': g_cmt, 'ida_comment': i_cmt})
        if include_signatures and src_sig and (src_sig != dst_sig):
            if dst_sig_unknown and (not overwrite_named):
                conflicts.append({'kind': 'signature', 'reason': 'destination_unhydrated', 'rva': hex(rva), 'ghidra_addr': ghidra_addr, 'ida_addr': ida_addr, 'ghidra_signature': g_sig, 'ida_signature': i_sig})
            elif overwrite_named or not dst_sig:
                signatures.append({'rva': hex(rva), 'source_addr': src_addr, 'target_addr': dst_addr, 'signature': src_sig})
            else:
                conflicts.append({'kind': 'signature', 'rva': hex(rva), 'ghidra_addr': ghidra_addr, 'ida_addr': ida_addr, 'ghidra_signature': g_sig, 'ida_signature': i_sig})
    return {'direction': direction, 'ghidra_image_base': hex(g_base), 'ida_image_base': hex(i_base), 'delta': hex(g_base - i_base), 'matched_functions': len(pairs), 'renames': renames, 'comments': comments, 'signatures': signatures, 'conflicts': conflicts, 'summary': {'matched_functions': len(pairs), 'renames': len(renames), 'comments': len(comments), 'signatures': len(signatures), 'conflicts': len(conflicts)}}
# <<< end generated from ghydra/core/ida_sync.py
# >>> generated from ghydra/core/frida_trace.py (91a9ad456dfb5c7f) — edit the core, then run scripts/gen_core.py
_CORE_FRIDA_MAX_CAPTURE_EVENTS = 5000

_CORE_FRIDA_MAX_HOOKS = 64

_CORE_FRIDA_MAX_DURATION_SEC = 120.0

_CORE_FRIDA_MAX_ARG_PREVIEW = 256

_CORE_FRIDA_MAX_DUMP_BYTES = 64 * 1024 * 1024

_CORE_FRIDA_MAX_OBSERVED_STRINGS = 50

_CORE_FRIDA_MAX_COMPARISON_DIFFS = 50

_CORE_FRIDA_VALID_ARG_TYPES = ('ptr', 'int', 'uint', 'utf8', 'utf16', 'ansi', 'bytes')

_CORE_FRIDA_CAPTURE_ID_RE = re.compile('^[A-Za-z0-9._-]{1,64}$')

_CORE_FRIDA_HEX_EA_RE = re.compile('^(?:0[xX])?[0-9a-fA-F]+$')

_CORE_FRIDA_NON_IMAGE_SPACES = frozenset({'external', 'stack', 'register', 'const', 'unique', 'hash', 'variable'})

def _core_frida_validate_capture_id(capture_id):
    """Validate and return a safe capture identifier usable as a filename stem."""
    text = str(capture_id or '').strip()
    if not text or text.startswith('.') or '..' in text or ('/' in text) or ('\\' in text) or (not _CORE_FRIDA_CAPTURE_ID_RE.match(text)):
        raise ValueError(f"Invalid Frida capture ID {capture_id!r}; expected 1-64 characters of [A-Za-z0-9._-] without leading dot or '..'.")
    return text

def _core_frida_capture_digest(target, scenario=''):
    """Stable 12-hex capture identifier prefix derived from target and scenario."""
    key = f"{str(target or '').strip()}|{str(scenario or '').strip()}"
    return hashlib.sha256(key.encode('utf-8')).hexdigest()[:12]

def _core_frida_parse_ea(value):
    """Parse an integer, ``0x`` hex, or ``space:hex`` address into a non-negative int."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    text = str(value).strip()
    if not text or '::' in text or '_' in text:
        return None
    if ':' in text:
        space, rest = text.split(':', 1)
        sp = space.strip()
        if not sp or sp.lower() in _CORE_FRIDA_NON_IMAGE_SPACES:
            return None
        text = rest.strip()
    if not text or not _CORE_FRIDA_HEX_EA_RE.match(text):
        return None
    try:
        parsed = int(text, 16)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None

def _core_frida_normalize_hook_specs(specs, *, static_image_base=None, runtime_module_base=None, module_name=''):
    """Validate and normalize hook specifications into a uniform list of dicts."""
    if specs is None:
        raise ValueError('At least one Frida hook target is required.')
    raw_items: Any = specs
    if isinstance(specs, str):
        text = specs.strip()
        if not text:
            raise ValueError('At least one Frida hook target is required.')
        if text.startswith('[') or text.startswith('{'):
            try:
                raw_items = json.loads(text)
            except ValueError as exc:
                raise ValueError(f'Invalid hooks JSON: {exc}') from exc
        else:
            raw_items = [{'target': part.strip()} for part in text.split(',') if part.strip()]
    if isinstance(raw_items, dict):
        raw_items = [raw_items]
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError('hooks must be a non-empty list, dict, or JSON string.')
    if len(raw_items) > _CORE_FRIDA_MAX_HOOKS:
        raise ValueError(f'Too many Frida hooks ({len(raw_items)}); maximum is {_CORE_FRIDA_MAX_HOOKS}.')
    s_base = _core_frida_parse_ea(static_image_base)
    r_base = _core_frida_parse_ea(runtime_module_base)
    if static_image_base not in (None, '') and s_base is None:
        raise ValueError(f'Invalid static_image_base {static_image_base!r}.')
    if runtime_module_base not in (None, '') and r_base is None:
        raise ValueError(f'Invalid runtime_module_base {runtime_module_base!r}.')
    normalized: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_items):
        if isinstance(item, str):
            entry: Dict[str, Any] = {'target': item.strip()}
        elif isinstance(item, dict):
            entry = dict(item)
        else:
            raise ValueError(f'Hook #{idx} must be a string or object.')
        raw_target = entry.get('target')
        if raw_target is None or isinstance(raw_target, bool):
            raise ValueError(f"Hook #{idx} is missing a valid 'target'.")
        target = str(raw_target).strip()
        if not target:
            raise ValueError(f"Hook #{idx} 'target' must not be empty.")
        raw_arg_types = entry.get('arg_types')
        arg_types: List[str] = []
        if raw_arg_types is not None:
            if not isinstance(raw_arg_types, list):
                raise ValueError(f"Hook {target!r} 'arg_types' must be a list.")
            for at in raw_arg_types:
                at_norm = str(at or '').strip().lower()
                if at_norm not in _CORE_FRIDA_VALID_ARG_TYPES:
                    raise ValueError(f'Hook {target!r} unsupported arg type {at!r}; expected {_CORE_FRIDA_VALID_ARG_TYPES}.')
                arg_types.append(at_norm)
        raw_count = entry.get('arg_count')
        if raw_count is not None:
            if isinstance(raw_count, bool):
                raise ValueError(f"Hook {target!r} 'arg_count' must be an integer.")
            try:
                arg_count = int(raw_count)
            except (TypeError, ValueError) as exc:
                raise ValueError(f'Hook {target!r} invalid arg_count {raw_count!r}.') from exc
            if not 0 <= arg_count <= 8:
                raise ValueError(f'Hook {target!r} arg_count {arg_count} out of range (0-8).')
        else:
            arg_count = len(arg_types) if arg_types else 2
        if not arg_types:
            arg_types = ['ptr'] * arg_count
        elif len(arg_types) < arg_count:
            arg_types = arg_types + ['ptr'] * (arg_count - len(arg_types))
        else:
            arg_types = arg_types[:arg_count]
        kind = ''
        symbol = ''
        mod = str(entry.get('module') or module_name or '').strip()
        rva: Optional[int] = None
        static_addr: Optional[int] = None
        runtime_addr: Optional[int] = None
        lowered = target.lower()
        mode_hint = str(entry.get('mode') or '').strip().lower()
        if lowered.startswith('export:'):
            kind = 'export'
            symbol = target.split(':', 1)[1].strip()
        elif lowered.startswith('symbol:'):
            kind = 'symbol'
            symbol = target.split(':', 1)[1].strip()
        elif lowered.startswith('rva:'):
            kind = 'rva'
            parsed = _core_frida_parse_ea(target.split(':', 1)[1].strip())
            if parsed is None:
                raise ValueError(f'Invalid RVA target {target!r}.')
            rva = parsed
        elif '!' in target:
            kind = 'module_export'
            mod_part, sym_part = target.split('!', 1)
            mod = mod_part.strip() or mod
            symbol = sym_part.strip()
        elif lowered.startswith('0x') or (':' in target and '::' not in target):
            parsed = _core_frida_parse_ea(target)
            if parsed is None:
                raise ValueError(f'Invalid address target {target!r}.')
            kind = 'address'
            if mode_hint == 'rva':
                kind = 'rva'
                rva = parsed
            elif mode_hint == 'static' or (s_base is not None and mode_hint != 'runtime' and (parsed >= s_base)):
                static_addr = parsed
                if s_base is not None and parsed >= s_base:
                    rva = parsed - s_base
            else:
                runtime_addr = parsed
                if r_base is not None and parsed >= r_base:
                    rva = parsed - r_base
        else:
            kind = 'export'
            symbol = target
        if kind in ('export', 'symbol', 'module_export') and (not symbol):
            raise ValueError(f'Hook {target!r} has empty symbol/export name.')
        if rva is not None:
            if static_addr is None and s_base is not None:
                static_addr = s_base + rva
            if runtime_addr is None and r_base is not None:
                runtime_addr = r_base + rva
        hook_id = str(entry.get('id') or f"h{idx}_{re.sub('[^A-Za-z0-9_]+', '_', target)[:32]}")
        normalized.append({'id': hook_id, 'target': target, 'kind': kind, 'module': mod, 'symbol': symbol, 'rva': hex(rva) if rva is not None else None, 'static_addr': hex(static_addr) if static_addr is not None else None, 'runtime_addr': hex(runtime_addr) if runtime_addr is not None else None, 'arg_count': arg_count, 'arg_types': arg_types, 'read_return': bool(entry.get('read_return', True)), 'backtrace': bool(entry.get('backtrace', False))})
    return normalized

def _core_frida_build_capture_agent_js(hooks, *, stalker_module='', max_events=2000, max_arg_preview=_CORE_FRIDA_MAX_ARG_PREVIEW):
    """Build a parameterized Frida JS instrumentation script without raw JS interpolation."""
    cap_events = max(1, min(int(max_events), _CORE_FRIDA_MAX_CAPTURE_EVENTS))
    cap_preview = max(16, min(int(max_arg_preview), 4096))
    config = {'hooks': hooks, 'stalker_module': str(stalker_module or '').strip(), 'max_events': cap_events, 'max_arg_preview': cap_preview}
    cfg_json = json.dumps(config, separators=(',', ':'))
    return f"'use strict';\nvar CONFIG = {cfg_json};\nvar EVENT_COUNT = 0;\nvar TRUNCATED_SENT = false;\nvar COV_BLOCKS = {{}};\nvar MODULE_BASES = {{}};\nfunction resolveModuleBase(modName) {{\n  if (modName && MODULE_BASES[modName]) return MODULE_BASES[modName];\n  var mods = Process.enumerateModules();\n  var m = null;\n  if (modName) {{\n    m = Process.findModuleByName(modName);\n  }} else if (mods.length > 0) {{\n    m = mods[0];\n  }}\n  if (m) {{\n    if (modName) MODULE_BASES[modName] = m;\n    return m;\n  }}\n  return null;\n}}\nfunction readArgVal(valPtr, kind) {{\n  try {{\n    if (kind === 'int') return valPtr.toInt32();\n    if (kind === 'uint') return valPtr.toUInt32();\n    if (kind === 'utf8') return valPtr.isNull() ? null : String(valPtr.readUtf8String(CONFIG.max_arg_preview) || '').slice(0, CONFIG.max_arg_preview);\n    if (kind === 'utf16') return valPtr.isNull() ? null : String(valPtr.readUtf16String(CONFIG.max_arg_preview) || '').slice(0, CONFIG.max_arg_preview);\n    if (kind === 'ansi') return valPtr.isNull() ? null : String(valPtr.readAnsiString(CONFIG.max_arg_preview) || '').slice(0, CONFIG.max_arg_preview);\n    if (kind === 'bytes') {{\n      if (valPtr.isNull()) return null;\n      var buf = valPtr.readByteArray(Math.min(64, CONFIG.max_arg_preview));\n      if (!buf) return null;\n      var u8 = new Uint8Array(buf);\n      var hex = [];\n      for (var i = 0; i < u8.length; i++) hex.push(('0' + u8[i].toString(16)).slice(-2));\n      return hex.join('');\n    }}\n    return valPtr.toString();\n  }} catch (e) {{\n    return valPtr.toString();\n  }}\n}}\nfunction emitEvent(ev) {{\n  if (EVENT_COUNT >= CONFIG.max_events) {{\n    if (!TRUNCATED_SENT) {{ TRUNCATED_SENT = true; send({{type: 'truncated', max_events: CONFIG.max_events}}); }}\n    return;\n  }}\n  EVENT_COUNT += 1;\n  ev.seq = EVENT_COUNT;\n  send({{type: 'event', event: ev}});\n}}\nfunction resolveHookAddress(h) {{\n  if (h.runtime_addr) return ptr(h.runtime_addr);\n  if (h.kind === 'rva' && h.rva) {{\n    var m = resolveModuleBase(h.module || '');\n    return m ? m.base.add(ptr(h.rva)) : null;\n  }}\n  if (h.kind === 'module_export') return Module.findExportByName(h.module || null, h.symbol);\n  if (h.kind === 'export') return Module.findExportByName(h.module || null, h.symbol);\n  if (h.kind === 'symbol') {{\n    try {{ return DebugSymbol.fromName(h.symbol).address; }} catch (e) {{ return null; }}\n  }}\n  return null;\n}}\nCONFIG.hooks.forEach(function (h) {{\n  var addr = resolveHookAddress(h);\n  if (!addr || addr.isNull()) {{\n    send({{type: 'hook_error', hook_id: h.id, target: h.target, error: 'Could not resolve target address'}});\n    return;\n  }}\n  try {{\n    Interceptor.attach(addr, {{\n      onEnter: function (args) {{\n        var parsed = [];\n        for (var i = 0; i < h.arg_count; i++) parsed.push(readArgVal(args[i], h.arg_types[i] || 'ptr'));\n        var bt = null;\n        if (h.backtrace) {{\n          try {{ bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 8).map(function (p) {{ return p.toString(); }}); }} catch (e) {{ bt = null; }}\n        }}\n        this._ghydraCall = {{ts_ms: Date.now(), tid: Process.getCurrentThreadId(), hook_id: h.id, target: h.target, addr: addr.toString(), rva: h.rva, args: parsed, backtrace: bt}};\n        if (!h.read_return) {{\n          this._ghydraCall.phase = 'enter';\n          emitEvent(this._ghydraCall);\n        }}\n      }},\n      onLeave: function (retval) {{\n        if (!h.read_return || !this._ghydraCall) return;\n        this._ghydraCall.phase = 'complete';\n        this._ghydraCall.retval = retval ? retval.toString() : null;\n        emitEvent(this._ghydraCall);\n      }}\n    }});\n    send({{type: 'hook_ready', hook_id: h.id, target: h.target, addr: addr.toString()}});\n  }} catch (e) {{\n    send({{type: 'hook_error', hook_id: h.id, target: h.target, error: String(e)}});\n  }}\n}});\nif (CONFIG.stalker_module) {{\n  var sm = resolveModuleBase(CONFIG.stalker_module);\n  if (sm) {{\n    var baseAddr = sm.base;\n    var endAddr = baseAddr.add(sm.size);\n    Process.enumerateThreads().slice(0, 8).forEach(function (th) {{\n      try {{\n        Stalker.follow(th.id, {{\n          events: {{compile: true}},\n          onReceive: function (events) {{\n            Stalker.parse(events, {{annotate: false}}).forEach(function (ev) {{\n              var p = ptr(ev[1]);\n              if (p.compare(baseAddr) >= 0 && p.compare(endAddr) < 0) COV_BLOCKS[p.sub(baseAddr).toString()] = 1;\n            }});\n          }}\n        }});\n      }} catch (e) {{}}\n    }});\n  }}\n}}\nrpc.exports = {{ getCoverage: function () {{ return Object.keys(COV_BLOCKS); }} }};\n"

def _core_frida_summarize_capture(capture):
    """Build deterministic statistics for a captured Frida session."""
    events = capture.get('events') if isinstance(capture.get('events'), list) else []
    call_counts: Dict[str, int] = {}
    threads = set()
    observed_strings: List[str] = []
    seen_strings = set()
    min_ts: Optional[int] = None
    max_ts: Optional[int] = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        tgt = str(ev.get('target') or ev.get('hook_id') or '?')
        call_counts[tgt] = call_counts.get(tgt, 0) + 1
        if ev.get('tid') is not None:
            threads.add(ev['tid'])
        ts = ev.get('ts_ms')
        if isinstance(ts, (int, float)) and (not isinstance(ts, bool)):
            ts_int = int(ts)
            min_ts = ts_int if min_ts is None else min(min_ts, ts_int)
            max_ts = ts_int if max_ts is None else max(max_ts, ts_int)
        for arg in ev.get('args') or []:
            if isinstance(arg, str) and arg and (not arg.startswith('0x')) and (len(observed_strings) < _CORE_FRIDA_MAX_OBSERVED_STRINGS):
                clean = arg[:_CORE_FRIDA_MAX_ARG_PREVIEW]
                if clean not in seen_strings:
                    seen_strings.add(clean)
                    observed_strings.append(clean)
    cov = capture.get('coverage_rvas') if isinstance(capture.get('coverage_rvas'), list) else []
    return {'event_count': len(events), 'truncated': bool(capture.get('truncated')), 'unique_hooks': len(call_counts), 'call_counts': call_counts, 'unique_threads': len(threads), 'coverage_block_count': len(set((str(x) for x in cov))), 'duration_ms': max_ts - min_ts if min_ts is not None and max_ts is not None else 0, 'observed_strings': observed_strings}

def _core_frida_compare_process_captures(capture_a, capture_b):
    """Compare two Frida process captures (hooks called, call counts, return values, coverage)."""
    sum_a = _core_frida_summarize_capture(capture_a)
    sum_b = _core_frida_summarize_capture(capture_b)
    counts_a = sum_a['call_counts']
    counts_b = sum_b['call_counts']
    keys_a = set(counts_a)
    keys_b = set(counts_b)
    only_in_a = sorted(keys_a - keys_b)
    only_in_b = sorted(keys_b - keys_a)
    deltas = []
    for k in sorted(keys_a | keys_b):
        ca = counts_a.get(k, 0)
        cb = counts_b.get(k, 0)
        if ca != cb:
            deltas.append({'target': k, 'count_a': ca, 'count_b': cb, 'delta': cb - ca})

    def _ret_map(cap):
        out: Dict[str, List[str]] = {}
        for ev in cap.get('events') or []:
            if not isinstance(ev, dict) or ev.get('retval') is None:
                continue
            tgt = str(ev.get('target') or ev.get('hook_id') or '?')
            vals = out.setdefault(tgt, [])
            rv = str(ev.get('retval'))
            if rv not in vals and len(vals) < 10:
                vals.append(rv)
        return out
    rets_a = _ret_map(capture_a)
    rets_b = _ret_map(capture_b)
    retval_diffs = []
    for k in sorted(keys_a & keys_b):
        va = rets_a.get(k, [])
        vb = rets_b.get(k, [])
        if va != vb and len(retval_diffs) < _CORE_FRIDA_MAX_COMPARISON_DIFFS:
            retval_diffs.append({'target': k, 'retvals_a': va, 'retvals_b': vb})

    def _arg_map(cap):
        out: Dict[str, List[Any]] = {}
        for ev in cap.get('events') or []:
            if not isinstance(ev, dict):
                continue
            tgt = str(ev.get('target') or ev.get('hook_id') or '?')
            vals = out.setdefault(tgt, [])
            sample = list(ev.get('args') or [])
            if sample and sample not in vals and (len(vals) < 5):
                vals.append(sample)
        return out
    args_a = _arg_map(capture_a)
    args_b = _arg_map(capture_b)
    arg_diffs = []
    for k in sorted(keys_a & keys_b):
        aa = args_a.get(k, [])
        ab = args_b.get(k, [])
        if aa != ab and len(arg_diffs) < _CORE_FRIDA_MAX_COMPARISON_DIFFS:
            arg_diffs.append({'target': k, 'samples_a': aa, 'samples_b': ab})
    cov_a = set((str(x).lower() for x in capture_a.get('coverage_rvas') or []))
    cov_b = set((str(x).lower() for x in capture_b.get('coverage_rvas') or []))
    return {'capture_a': str(capture_a.get('id') or capture_a.get('target') or 'a'), 'capture_b': str(capture_b.get('id') or capture_b.get('target') or 'b'), 'summary_a': sum_a, 'summary_b': sum_b, 'only_in_a': only_in_a, 'only_in_b': only_in_b, 'call_count_deltas': deltas[:_CORE_FRIDA_MAX_COMPARISON_DIFFS], 'retval_diffs': retval_diffs, 'arg_diffs': arg_diffs, 'coverage_only_a': sorted(cov_a - cov_b)[:_CORE_FRIDA_MAX_COMPARISON_DIFFS], 'coverage_only_b': sorted(cov_b - cov_a)[:_CORE_FRIDA_MAX_COMPARISON_DIFFS]}

def _core_frida_correlate_capture_with_static(capture, ghidra_image_base, ghidra_functions=None):
    """Translate captured runtime hooks and Stalker blocks onto Ghidra static addresses."""
    g_base = _core_frida_parse_ea(ghidra_image_base)
    if g_base is None:
        raise ValueError(f'Invalid ghidra_image_base {ghidra_image_base!r}.')
    fn_ranges: List[tuple[int, int, str]] = []
    fn_by_ea: Dict[int, str] = {}
    for fn in ghidra_functions or []:
        if not isinstance(fn, dict) or fn.get('isExternal') is True:
            continue
        ea = _core_frida_parse_ea(fn.get('address') if fn.get('address') is not None else fn.get('addr'))
        if ea is None:
            continue
        name = str(fn.get('name') or hex(ea))
        fn_by_ea[ea] = name
        raw_sz = fn.get('size')
        sz = _core_frida_parse_ea(raw_sz) if isinstance(raw_sz, str) else int(raw_sz) if isinstance(raw_sz, int) and (not isinstance(raw_sz, bool)) and (raw_sz > 0) else 0
        if sz and sz > 0:
            fn_ranges.append((ea, ea + sz, name))

    def _lookup_fn(static_ea):
        if static_ea in fn_by_ea:
            return fn_by_ea[static_ea]
        for start, end, nm in fn_ranges:
            if start <= static_ea < end:
                return nm
        return ''
    mod_base = _core_frida_parse_ea(capture.get('runtime_module_base'))
    grouped: Dict[int, Dict[str, Any]] = {}
    for ev in capture.get('events') or []:
        if not isinstance(ev, dict):
            continue
        rva = _core_frida_parse_ea(ev.get('rva'))
        if rva is None and mod_base is not None:
            rt = _core_frida_parse_ea(ev.get('addr'))
            if rt is not None and rt >= mod_base:
                rva = rt - mod_base
        if rva is None:
            continue
        static_ea = g_base + rva
        slot = grouped.setdefault(static_ea, {'static_addr': hex(static_ea), 'rva': hex(rva), 'target': str(ev.get('target') or ''), 'function': _lookup_fn(static_ea), 'call_count': 0, 'sample_retvals': [], 'sample_args': []})
        slot['call_count'] += 1
        rv = ev.get('retval')
        if rv is not None and str(rv) not in slot['sample_retvals'] and (len(slot['sample_retvals']) < 5):
            slot['sample_retvals'].append(str(rv))
        args = ev.get('args') or []
        if args and len(slot['sample_args']) < 3 and (args not in slot['sample_args']):
            slot['sample_args'].append(args)
    ann_rows: List[Dict[str, Any]] = []
    for static_ea in sorted(grouped):
        slot = grouped[static_ea]
        parts = [f"Frida observed {slot['call_count']}x"]
        if slot['target']:
            parts.append(f"hook={slot['target']}")
        if slot['sample_args']:
            parts.append(f"args={json.dumps(slot['sample_args'][0], default=str)[:120]}")
        if slot['sample_retvals']:
            parts.append(f"ret={','.join(slot['sample_retvals'][:3])}")
        comment = ' | '.join(parts)
        ann_rows.append({'static_addr': slot['static_addr'], 'rva': slot['rva'], 'function': slot['function'], 'call_count': slot['call_count'], 'comment': comment})
    cov_static: List[str] = []
    for raw_rva in capture.get('coverage_rvas') or []:
        rva = _core_frida_parse_ea(raw_rva)
        if rva is not None:
            cov_static.append(hex(g_base + rva))
    return {'capture_id': str(capture.get('id') or ''), 'ghidra_image_base': hex(g_base), 'runtime_module_base': hex(mod_base) if mod_base is not None else None, 'matched_annotations': len(ann_rows), 'annotations': ann_rows, 'coverage_block_count': len(set(cov_static)), 'coverage_static_addrs': sorted(set(cov_static))[:200]}
# <<< end generated from ghydra/core/frida_trace.py
# >>> generated from ghydra/core/emu_core.py (1f040879919290b0) — edit the core, then run scripts/gen_core.py
_CORE_EMU_MAX_STEPS = 100000

_CORE_EMU_MAX_TIMEOUT_SEC = 10.0

_CORE_EMU_MAX_CODE_BYTES = 1048576

_CORE_EMU_MAX_MEM_REGIONS = 32

_CORE_EMU_DEFAULT_STACK_ADDR = 2147418112

_CORE_EMU_DEFAULT_STACK_SIZE = 65536

_CORE_EMU_DEFAULT_HEAP_ADDR = 536870912

_CORE_EMU_RETURN_SENTINEL = 2147479552

_CORE_EMU_SUPPORTED_ARCHS = ('x86', 'x86_64', 'arm', 'arm_thumb', 'arm64', 'mips32', 'mips64', 'riscv32', 'riscv64')

_CORE_EMU_HEX_EA_RE = re.compile('^(?:0[xX])?[0-9a-fA-F]+$')

_CORE_EMU_NON_IMAGE_SPACES = frozenset({'external', 'stack', 'register', 'const', 'unique', 'hash', 'variable'})

def _core_emu_parse_ea(value):
    """Parse an integer, ``0x`` hex, or ``space:hex`` address into a non-negative int."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    text = str(value).strip()
    if not text or '::' in text or '_' in text:
        return None
    if ':' in text:
        space, rest = text.split(':', 1)
        sp = space.strip()
        if not sp or sp.lower() in _CORE_EMU_NON_IMAGE_SPACES:
            return None
        text = rest.strip()
    if not text or not _CORE_EMU_HEX_EA_RE.match(text):
        return None
    try:
        parsed = int(text, 16)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None

def _core_emu_normalize_arch(raw_arch):
    """Map short names or Ghidra language IDs (``x86:LE:64:default``) to arch metadata."""
    text = str(raw_arch or '').strip()
    if not text:
        raise ValueError('Target architecture is required.')
    lower = text.lower()
    if ':' in text:
        parts = [p.strip().lower() for p in text.split(':')]
        fam = parts[0] if len(parts) > 0 else ''
        endian = 'be' if len(parts) > 1 and parts[1] == 'be' else 'le'
        bits_tok = parts[2] if len(parts) > 2 else ''
        variant = parts[3] if len(parts) > 3 else ''
        if fam in ('x86', 'x86_64'):
            is64 = bits_tok == '64'
            return {'arch': 'x86_64' if is64 else 'x86', 'bits': 64 if is64 else 32, 'endian': endian, 'ptr_size': 8 if is64 else 4}
        if fam in ('aarch64', 'arm64'):
            return {'arch': 'arm64', 'bits': 64, 'endian': endian, 'ptr_size': 8}
        if fam == 'arm':
            is_thumb = 'thumb' in lower
            return {'arch': 'arm_thumb' if is_thumb else 'arm', 'bits': 32, 'endian': endian, 'ptr_size': 4}
        if fam == 'mips':
            is64 = bits_tok == '64'
            return {'arch': 'mips64' if is64 else 'mips32', 'bits': 64 if is64 else 32, 'endian': endian, 'ptr_size': 8 if is64 else 4}
        if fam in ('riscv', 'risc-v'):
            is64 = bits_tok == '64'
            return {'arch': 'riscv64' if is64 else 'riscv32', 'bits': 64 if is64 else 32, 'endian': endian, 'ptr_size': 8 if is64 else 4}
        raise ValueError(f'Unsupported Ghidra language ID {raw_arch!r} for emulation.')
    alias_map = {'x86': ('x86', 32, 'le'), 'i386': ('x86', 32, 'le'), 'x86_32': ('x86', 32, 'le'), 'x86_64': ('x86_64', 64, 'le'), 'x64': ('x86_64', 64, 'le'), 'amd64': ('x86_64', 64, 'le'), 'arm': ('arm', 32, 'le'), 'arm32': ('arm', 32, 'le'), 'arm_thumb': ('arm_thumb', 32, 'le'), 'thumb': ('arm_thumb', 32, 'le'), 'arm64': ('arm64', 64, 'le'), 'aarch64': ('arm64', 64, 'le'), 'mips': ('mips32', 32, 'be'), 'mips32': ('mips32', 32, 'be'), 'mipsbe': ('mips32', 32, 'be'), 'mipsel': ('mips32', 32, 'le'), 'mips64': ('mips64', 64, 'be'), 'mips64el': ('mips64', 64, 'le'), 'riscv32': ('riscv32', 32, 'le'), 'riscv64': ('riscv64', 64, 'le')}
    if lower in alias_map:
        canon, bits, endian = alias_map[lower]
        return {'arch': canon, 'bits': bits, 'endian': endian, 'ptr_size': bits // 8}
    raise ValueError(f'Unsupported emulation architecture {raw_arch!r}; expected one of {_CORE_EMU_SUPPORTED_ARCHS}.')

def _core_emu_calling_convention_for(arch, os_hint=''):
    """Return register-argument & ABI conventions for *arch* and optional *os_hint*."""
    norm = _core_emu_normalize_arch(arch)
    canon = norm['arch']
    os_low = str(os_hint or '').strip().lower()
    if canon == 'x86_64':
        if 'win' in os_low or 'pe' in os_low:
            arg_regs = ['rcx', 'rdx', 'r8', 'r9']
        else:
            arg_regs = ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9']
        return {'arg_regs': arg_regs, 'ret_reg': 'rax', 'sp_reg': 'rsp', 'pc_reg': 'rip', 'lr_reg': '', 'stack_args': True}
    if canon == 'x86':
        return {'arg_regs': [], 'ret_reg': 'eax', 'sp_reg': 'esp', 'pc_reg': 'eip', 'lr_reg': '', 'stack_args': True}
    if canon == 'arm64':
        return {'arg_regs': ['x0', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7'], 'ret_reg': 'x0', 'sp_reg': 'sp', 'pc_reg': 'pc', 'lr_reg': 'x30', 'stack_args': True}
    if canon in ('arm', 'arm_thumb'):
        return {'arg_regs': ['r0', 'r1', 'r2', 'r3'], 'ret_reg': 'r0', 'sp_reg': 'sp', 'pc_reg': 'pc', 'lr_reg': 'lr', 'stack_args': True}
    if canon in ('mips32', 'mips64'):
        return {'arg_regs': ['a0', 'a1', 'a2', 'a3'], 'ret_reg': 'v0', 'sp_reg': 'sp', 'pc_reg': 'pc', 'lr_reg': 'ra', 'stack_args': True}
    return {'arg_regs': ['a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7'], 'ret_reg': 'a0', 'sp_reg': 'sp', 'pc_reg': 'pc', 'lr_reg': 'ra', 'stack_args': False}

def _core_emu_decode_hex_blob(raw_hex, *, field='code_hex', allow_empty=False):
    if isinstance(raw_hex, bool) or raw_hex is None:
        if allow_empty:
            return b''
        raise ValueError(f'{field} is required.')
    cleaned = re.sub('\\s+', '', str(raw_hex))
    if cleaned.lower().startswith('0x'):
        cleaned = cleaned[2:]
    if not cleaned:
        if allow_empty:
            return b''
        raise ValueError(f'{field} must not be empty.')
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f'Invalid hex bytes in {field}: {exc}') from exc

def _core_emu_validate_request(code_hex, arch, base_addr, *, end_addr=None, regs=None, mem_writes=None, args=None, max_steps=10000, timeout_sec=5.0, os_hint=''):
    """Validate and normalize an emulation request into deterministic execution inputs."""
    import json
    arch_info = _core_emu_normalize_arch(arch)
    code_bytes = _core_emu_decode_hex_blob(code_hex, field='code_hex')
    if len(code_bytes) > _CORE_EMU_MAX_CODE_BYTES:
        raise ValueError(f'Code slice too large ({len(code_bytes)} bytes; max {_CORE_EMU_MAX_CODE_BYTES}).')
    base_ea = _core_emu_parse_ea(base_addr)
    if base_ea is None:
        raise ValueError(f'Invalid base_addr {base_addr!r}.')
    end_ea = None
    if end_addr not in (None, ''):
        end_ea = _core_emu_parse_ea(end_addr)
        if end_ea is None:
            raise ValueError(f'Invalid end_addr {end_addr!r}.')
    if isinstance(max_steps, bool):
        raise ValueError(f'Invalid max_steps {max_steps!r}.')
    try:
        steps_int = int(max_steps)
    except (TypeError, ValueError) as exc:
        raise ValueError(f'Invalid max_steps {max_steps!r}: {exc}') from exc
    if steps_int <= 0 or steps_int > _CORE_EMU_MAX_STEPS:
        raise ValueError(f'max_steps {steps_int} out of range (1..{_CORE_EMU_MAX_STEPS}).')
    if isinstance(timeout_sec, bool):
        raise ValueError(f'Invalid timeout_sec {timeout_sec!r}.')
    try:
        t_float = float(timeout_sec)
    except (TypeError, ValueError) as exc:
        raise ValueError(f'Invalid timeout_sec {timeout_sec!r}: {exc}') from exc
    if not math.isfinite(t_float) or t_float <= 0 or t_float > _CORE_EMU_MAX_TIMEOUT_SEC:
        raise ValueError(f'timeout_sec {timeout_sec!r} out of range (0..{_CORE_EMU_MAX_TIMEOUT_SEC}].')
    parsed_regs: Dict[str, int] = {}
    raw_regs = regs
    if isinstance(raw_regs, str) and raw_regs.strip():
        try:
            raw_regs = json.loads(raw_regs)
        except ValueError as exc:
            raise ValueError(f'Invalid regs JSON: {exc}') from exc
    if raw_regs not in (None, ''):
        if not isinstance(raw_regs, dict):
            raise ValueError('regs must be a JSON object mapping register names to integer/hex values.')
        for k, v in raw_regs.items():
            r_name = str(k or '').strip().lower()
            if not r_name:
                continue
            val = _core_emu_parse_ea(v)
            if val is None:
                raise ValueError(f'Invalid register value {v!r} for {r_name!r}.')
            parsed_regs[r_name] = val
    parsed_writes: List[Dict[str, Any]] = []
    raw_writes = mem_writes
    if isinstance(raw_writes, str) and raw_writes.strip():
        try:
            raw_writes = json.loads(raw_writes)
        except ValueError as exc:
            raise ValueError(f'Invalid mem_writes JSON: {exc}') from exc
    if raw_writes not in (None, ''):
        if not isinstance(raw_writes, list):
            raise ValueError('mem_writes must be a JSON list of {address, data_hex/text/size}.')
        if len(raw_writes) > _CORE_EMU_MAX_MEM_REGIONS:
            raise ValueError(f'Too many memory regions ({len(raw_writes)}; max {_CORE_EMU_MAX_MEM_REGIONS}).')
        for idx, region in enumerate(raw_writes):
            if not isinstance(region, dict):
                raise ValueError(f'Memory region #{idx} must be an object.')
            r_addr = _core_emu_parse_ea(region.get('address') if region.get('address') is not None else region.get('addr'))
            if r_addr is None:
                raise ValueError(f'Memory region #{idx} missing valid address.')
            if region.get('data_hex') not in (None, ''):
                blob = _core_emu_decode_hex_blob(region.get('data_hex'), field=f'mem_writes[{idx}].data_hex', allow_empty=True)
            elif region.get('text') is not None:
                blob = str(region.get('text')).encode('utf-8') + b'\x00'
            elif region.get('size') is not None:
                if isinstance(region['size'], bool) or int(region['size']) <= 0 or int(region['size']) > _CORE_EMU_MAX_CODE_BYTES:
                    raise ValueError(f"Memory region #{idx} invalid size {region['size']!r}.")
                blob = b'\x00' * int(region['size'])
            else:
                raise ValueError(f'Memory region #{idx} requires data_hex, text, or size.')
            parsed_writes.append({'address': r_addr, 'bytes': blob})
    parsed_args: List[Any] = []
    raw_args = args
    if isinstance(raw_args, str) and raw_args.strip():
        try:
            raw_args = json.loads(raw_args)
        except ValueError as exc:
            raise ValueError(f'Invalid args JSON: {exc}') from exc
    if raw_args not in (None, ''):
        if not isinstance(raw_args, list):
            raise ValueError('args must be a JSON list of ints, strings, or buffer specs.')
        if len(raw_args) > 12:
            raise ValueError('Too many function arguments (max 12).')
        parsed_args = list(raw_args)
    return {'arch': arch_info, 'cc': _core_emu_calling_convention_for(arch_info['arch'], os_hint=os_hint), 'code_bytes': code_bytes, 'base_addr': base_ea, 'end_addr': end_ea, 'regs': parsed_regs, 'mem_writes': parsed_writes, 'args': parsed_args, 'max_steps': steps_int, 'timeout_sec': t_float}

def _core_emu_extract_readable_strings(memory_dumps, *, min_len=4, max_strings=100):
    """Scan dirty or output buffers for printable ASCII and UTF-16LE strings."""
    floor = max(2, int(min_len))
    cap = max(1, int(max_strings))
    results: List[Dict[str, Any]] = []
    seen = set()
    for base_label, raw_buf in (memory_dumps or {}).items():
        if not isinstance(raw_buf, (bytes, bytearray)) or not raw_buf:
            continue
        buf = bytes(raw_buf)
        base_ea = _core_emu_parse_ea(base_label) or 0
        ascii_used = set()
        start = None
        for idx, b in enumerate(buf):
            if 32 <= b <= 126:
                if start is None:
                    start = idx
            else:
                if start is not None and idx - start >= floor:
                    text = buf[start:idx].decode('ascii', errors='ignore')
                    addr_hex = hex(base_ea + start)
                    key = (addr_hex, text)
                    ascii_used.update(range(start, idx))
                    if key not in seen:
                        seen.add(key)
                        results.append({'address': addr_hex, 'encoding': 'ascii', 'text': text})
                        if len(results) >= cap:
                            return results
                start = None
        if start is not None and len(buf) - start >= floor:
            text = buf[start:].decode('ascii', errors='ignore')
            addr_hex = hex(base_ea + start)
            key = (addr_hex, text)
            ascii_used.update(range(start, len(buf)))
            if key not in seen:
                seen.add(key)
                results.append({'address': addr_hex, 'encoding': 'ascii', 'text': text})
                if len(results) >= cap:
                    return results
        for align in (0, 1):
            u_start = None
            pos = align
            while pos + 1 < len(buf):
                lo, hi = (buf[pos], buf[pos + 1])
                if pos not in ascii_used and 32 <= lo <= 126 and (hi == 0):
                    if u_start is None:
                        u_start = pos
                else:
                    if u_start is not None and (pos - u_start) // 2 >= floor:
                        text = buf[u_start:pos].decode('utf-16-le', errors='ignore')
                        addr_hex = hex(base_ea + u_start)
                        key = (addr_hex, text)
                        if key not in seen:
                            seen.add(key)
                            results.append({'address': addr_hex, 'encoding': 'utf16le', 'text': text})
                            if len(results) >= cap:
                                return results
                    u_start = None
                pos += 2
            if u_start is not None and (pos - u_start) // 2 >= floor:
                text = buf[u_start:pos].decode('utf-16-le', errors='ignore')
                addr_hex = hex(base_ea + u_start)
                key = (addr_hex, text)
                if key not in seen:
                    seen.add(key)
                    results.append({'address': addr_hex, 'encoding': 'utf16le', 'text': text})
                    if len(results) >= cap:
                        return results
    return results

def _core_emu_summarize_result(result):
    """Produce a compact overview dict for formatting and Ghidra comment generation."""
    return {'arch': result.get('arch'), 'stop_reason': result.get('stop_reason'), 'steps': result.get('steps', 0), 'return_value': result.get('return_value'), 'decoded_string_count': len(result.get('decoded_strings') or []), 'dirty_region_count': len(result.get('dirty_regions') or []), 'indirect_target_count': len(result.get('indirect_targets') or [])}
# <<< end generated from ghydra/core/emu_core.py


def safe_get(port: int, endpoint: str, params: dict | None = None) -> dict:
    """Make GET request to Ghidra instance"""
    return _make_request("GET", port, endpoint, params=params)

def safe_put(port: int, endpoint: str, data: dict,
             params: dict | None = None) -> dict:
    """Make PUT request to Ghidra instance with JSON payload"""
    headers = data.pop("headers", None) if isinstance(data, dict) else None
    return _make_request("PUT", port, endpoint, params=params,
                         json_data=data, headers=headers)

def safe_post(port: int, endpoint: str, data: Union[dict, str],
              params: dict | None = None) -> dict:
    """Perform a POST request to a specific Ghidra instance with JSON or text payload"""
    headers = None
    json_payload = None
    text_payload = None

    if isinstance(data, dict):
        headers = data.pop("headers", None)
        json_payload = data
    else:
        text_payload = data

    return _make_request("POST", port, endpoint, params=params,
                         json_data=json_payload, data=text_payload, headers=headers)

def safe_patch(port: int, endpoint: str, data: dict,
               params: dict | None = None) -> dict:
    """Perform a PATCH request to a specific Ghidra instance with JSON payload"""
    headers = data.pop("headers", None) if isinstance(data, dict) else None
    return _make_request("PATCH", port, endpoint, params=params,
                         json_data=data, headers=headers)

def safe_delete(port: int, endpoint: str, params: dict | None = None) -> dict:
    """Perform a DELETE request to a specific Ghidra instance"""
    return _make_request("DELETE", port, endpoint, params=params)


# ================= Text Formatters =================
# Format API responses as plain text for efficient LLM consumption

def format_error(response: dict) -> str:
    """Format an error response as plain text.

    A machine-readable code, when the error carries one, is kept in the text:
    the Kuna failures have a code an agent can branch on, and dropping it
    here would leave only the prose. The envelope's request id is kept too,
    so an agent that wants the server's log line for this exact failure has
    the handle to ask with.
    """
    if isinstance(response, dict) and "error" in response:
        err = response["error"]
        if isinstance(err, dict):
            message = err.get("message", "Unknown error")
            code = err.get("code")
            if code:
                text = f"Error [{code}]: {message}"
            else:
                text = f"Error: {message}"
        else:
            text = f"Error: {err}"
        request_id = response.get("id")
        if request_id:
            text += f" (request id: {request_id})"
        return text
    return "Error: Unknown error"


def _list_total(response: dict, items: list) -> int:
    """Total item count: the Javalin server nests it at meta.total; older builds
    used top-level size. Fall back to the page length."""
    meta = response.get("meta")
    if isinstance(meta, dict):
        if "total" in meta:
            return meta["total"]
        if "total_estimate" in meta:
            return meta["total_estimate"]
    return response.get("size", response.get("total_estimate", len(items)))


def format_functions_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format function list as plain text table"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Functions ({offset+1}-{offset+len(items)} of {total}):", ""]

    for fn in items:
        name = fn.get("name", "???")
        addr = fn.get("address", "???")
        sig = fn.get("signature", "")
        if len(sig) > 60:
            sig = sig[:57] + "..."
        lines.append(f"  {addr}  {name:<30}  {sig}")

    if offset + len(items) < total:
        lines.append(f"\n  ... {total - offset - len(items)} more (use offset={offset+limit})")

    return "\n".join(lines)


def format_function_info(response: dict, **kwargs) -> str:
    """Format single function info as plain text"""
    if not response.get("success", False):
        return format_error(response)

    fn = response.get("result", {})
    lines = [
        f"Function: {fn.get('name', '???')}",
        f"Address:  {fn.get('address', '???')}",
        f"Signature: {fn.get('signature', 'unknown')}",
    ]

    if fn.get("entryPoint"):
        lines.append(f"Entry:    {fn.get('entryPoint')}")
    if fn.get("returnType"):
        lines.append(f"Returns:  {fn.get('returnType')}")

    params = fn.get("parameters", [])
    if params:
        lines.append(f"Parameters ({len(params)}):")
        for p in params:
            lines.append(f"  {p.get('dataType', '?')} {p.get('name', '?')}")

    local_vars = fn.get("localVariables", [])
    if local_vars:
        lines.append(f"Local variables ({len(local_vars)}):")
        for v in local_vars[:10]:
            lines.append(f"  {v.get('dataType', '?')} {v.get('name', '?')}")
        if len(local_vars) > 10:
            lines.append(f"  ... and {len(local_vars) - 10} more")

    return "\n".join(lines)


def _address_map_text(result: dict) -> str:
    """The map from a decompiled line to the address behind it.

    The map travels only when the caller asked for it, so an answer that
    does not carry one is rendered exactly as it was before. Every entry is
    one line: the map of a big function is a list of hundreds of them, and a
    blob of JSON would be worse to read than the code it belongs to.
    """
    if not isinstance(result, dict):
        return ""
    entries = result.get("addressMap")
    if not isinstance(entries, list) or not entries:
        return ""
    lines = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        line = entry.get("line")
        address = entry.get("address")
        if line is None or address is None:
            continue
        lines.append(f"//   {line}: {address}")
    if not lines:
        return ""
    return "\n".join([f"// Addresses ({len(lines)} lines):"] + lines)


def format_decompile(response: dict, **kwargs) -> str:
    """Format decompiled code - just return the code"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    # Javalin server sends "decompilation"; older builds used "ccode"/"decompiled".
    code = result.get("decompilation") or result.get("ccode") or result.get("decompiled") or ""
    # The DTO carries its own success flag for decompiler-level failures.
    if not code and result.get("success") is False:
        return f"Decompilation failed: {result.get('errorMessage', 'unknown error')}"
    message = result.get("message")
    suggested_timeout = result.get("suggested_timeout_seconds")
    retry_recommended = bool(result.get("retry_recommended"))
    decompile_error = result.get("decompile_error") or result.get("errorMessage")

    # Line filtering happens client-side (the server returns the full function).
    start_line = kwargs.get("start_line")
    end_line = kwargs.get("end_line")
    max_lines = kwargs.get("max_lines")
    if code and (start_line or end_line or max_lines):
        all_lines = code.splitlines()
        total = len(all_lines)
        s = max(1, start_line or 1)
        e = min(end_line or total, total)
        if max_lines:
            e = min(e, s + max_lines - 1)
        selected = all_lines[s - 1:e]
        code = "\n".join([f"// lines {s}-{e} of {total}"] + selected)

    advisory_lines = []
    if retry_recommended:
        if message:
            advisory_lines.append(f"// {message}")
        if suggested_timeout:
            advisory_lines.append(f"// Suggested timeout: {suggested_timeout}s")
        if decompile_error:
            advisory_lines.append(f"// Decompiler error: {decompile_error}")

    # The address map is asked for, not asked about: an answer without one
    # is rendered exactly as it was before.
    address_map = _address_map_text(result)

    if advisory_lines:
        advisory_text = "\n".join(advisory_lines)
        if not code:
            return advisory_text
        # Case-insensitive containment without copying the decompilation:
        # code.lower() allocated a lowercased copy of the whole function
        # just to answer "is the advisory already in there?".
        if not re.search(re.escape(advisory_text), code, re.IGNORECASE):
            body = f"{code.rstrip()}\n\n{advisory_text}"
            return f"{body}\n\n{address_map}" if address_map else body

    if not code:
        return "Error: No decompiled code returned"

    return f"{code}\n\n{address_map}" if address_map else code


def format_disassembly(response: dict, **kwargs) -> str:
    """Format disassembly as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    # The javalin-port API returns the instruction list directly as `result`;
    # the legacy API nests it under result["instructions"]. Handle both.
    if isinstance(result, list):
        instructions = result
        result = {}
    else:
        instructions = result.get("instructions", [])

    # simplify_response converts instructions list to disassembly_text
    if not instructions and "disassembly_text" in result:
        disasm_text = result["disassembly_text"].rstrip()
        if not disasm_text:
            if "message" in result:
                return result["message"]
            if "warning" in result:
                return f"Warning: {result['warning']}"
            return "No disassembly available"
        return disasm_text

    if not instructions:
        if "message" in result:
            return result["message"]
        if "warning" in result:
            return f"Warning: {result['warning']}"
        return "No disassembly available"

    lines = []
    for instr in instructions:
        addr = instr.get("address", "")
        bytes_hex = instr.get("bytes", "")
        mnemonic = instr.get("mnemonic", "")
        operands = instr.get("operands", "")
        lines.append(f"  {addr}  {bytes_hex:<12} {mnemonic:<8} {operands}")

    # Surface truncation: the server caps a page (default 100 instructions) and the
    # raw list carries no hint that more follow, so a long function silently looks
    # complete. meta.total is the full instruction count for the function.
    meta = response.get("meta") or {}
    total = _list_total(response, instructions)
    offset = meta.get("offset") or 0
    shown = len(instructions)
    if offset + shown < total:
        more = total - offset - shown
        lines.append(f"\n  ... {more} more instruction(s) of {total} total (use offset={offset + shown})")

    return "\n".join(lines)


def format_xrefs(response: dict, to_addr: str | None = None, from_addr: str | None = None, **kwargs) -> str:
    """Format cross-references as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    # Handle both dict (with references key) and list format
    if isinstance(result, dict):
        items = result.get("references", [])
    else:
        items = result if isinstance(result, list) else []

    total = _list_total(response, items)
    target = to_addr or from_addr

    header = f"References"
    if target:
        header += f" {'to' if to_addr else 'from'} {target}"
    header += f" ({len(items)}"
    if total > len(items):
        header += f" of {total}"
    header += "):"

    lines = [header]
    for xref in items:
        # Server XrefDto uses fromAddress/toAddress/fromFunction; accept legacy names too.
        from_a = xref.get("fromAddress") or xref.get("from_addr", "???")
        to_a = xref.get("toAddress") or xref.get("to_addr", "")
        ref_type = xref.get("refType", "???")
        from_func_obj = xref.get("fromFunction") or xref.get("from_function") or ""
        to_func_obj = xref.get("toFunction") or ""

        # Extract function name if it is a dict
        if isinstance(from_func_obj, dict):
            from_func = from_func_obj.get("name", "")
        else:
            from_func = from_func_obj or ""
        to_func = to_func_obj.get("name", "") if isinstance(to_func_obj, dict) else (to_func_obj or "")

        line = f"  {from_a}"
        if from_addr and to_a:
            # listing refs FROM an address: the target is the interesting part
            line += f" -> {to_a}"
        line += f"  {ref_type:<10}"
        if from_func:
            line += f"  from {from_func}"
        if to_func and from_addr:
            line += f"  to {to_func}"
        lines.append(line)

    return "\n".join(lines)


def format_strings(response: dict, offset: int = 0, **kwargs) -> str:
    """Format strings list as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Strings ({offset+1}-{offset+len(items)} of {total}):", ""]

    for s in items:
        addr = s.get("address", "???")
        value = s.get("value", "")
        value = repr(value)[1:-1]
        if len(value) > 60:
            value = value[:57] + "..."
        lines.append(f"  {addr}  \"{value}\"")

    return "\n".join(lines)


def format_data_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format data items list as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Data items ({offset+1}-{offset+len(items)} of {total}):", ""]

    for d in items:
        addr = d.get("address", "???")
        label = d.get("label") or d.get("name", "")  # DataDto field is 'label'
        dtype = d.get("dataType", "???")  # Java returns 'dataType' not 'type'
        value = d.get("value", "")

        line = f"  {addr}  {dtype:<16}"
        if label and label != "(unnamed)":
            line += f"  {label}"
        if value:
            val_str = str(value)
            if len(val_str) > 30:
                val_str = val_str[:27] + "..."
            line += f"  = {val_str}"
        lines.append(line)

    return "\n".join(lines)


def format_instances(response: dict, **kwargs) -> str:
    """Format instances list as plain text"""
    # Handle both dict with 'instances' key and direct list
    if isinstance(response, dict):
        instances = response.get("instances", [])
    else:
        instances = response if isinstance(response, list) else []

    if not instances:
        return "No Ghidra instances found."

    lines = [f"Ghidra instances ({len(instances)}):", ""]

    for inst in instances:
        port = inst.get("port", "???")
        project = inst.get("project", "")
        file = inst.get("file", "")

        line = f"  :{port}"
        if project:
            line += f"  {project}"
        if file:
            line += f" / {file}"
        lines.append(line)

    return "\n".join(lines)


def format_instance_info(response: dict, **kwargs) -> str:
    """Format single instance info as plain text"""
    if "error" in response:
        return format_error(response)

    port = response.get("port", "???")
    program = response.get("program_name", "unknown")
    project = response.get("project", "")
    lang = response.get("language", "")
    base = response.get("base_address", "")
    lines = [f"Instance :{port}"]
    if project:
        lines.append(f"Project:  {project}")
    lines.append(f"Program:  {program}")
    if lang:
        lines.append(f"Language: {lang}")
    if base:
        lines.append(f"Base:     {base}")
    if response.get("function_count") is not None:
        lines.append(f"Functions: {response['function_count']}")
    if response.get("symbol_count") is not None:
        lines.append(f"Symbols:  {response['symbol_count']}")
    # /program does not report analysis state; only show it when actually present.
    if "analysis_complete" in response:
        lines.append(f"Analysis: {'complete' if response['analysis_complete'] else 'incomplete'}")

    return "\n".join(lines)


def format_memory(response: dict, **kwargs) -> str:
    """Format memory read as hex dump"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", response)
    addr = result.get("address", "???")
    hex_bytes = result.get("hex") or result.get("hexBytes") or ""
    if not hex_bytes and isinstance(result.get("bytes"), list):
        hex_bytes = "".join(f"{b:02x}" for b in result["bytes"])
    length = result.get("length", result.get("bytesRead", 0))

    lines = [f"Memory at {addr} ({length} bytes):"]

    if hex_bytes:
        hex_bytes = hex_bytes.replace(" ", "")  # Strip any spaces for safety
        byte_pairs = [hex_bytes[i:i+2] for i in range(0, len(hex_bytes), 2)]

        for i in range(0, len(byte_pairs), 16):
            chunk = byte_pairs[i:i+16]
            hex_part = " ".join(chunk)

            ascii_part = ""
            for bp in chunk:
                try:
                    b = int(bp, 16)
                    ascii_part += chr(b) if 32 <= b < 127 else "."
                except ValueError:
                    ascii_part += "?"

            lines.append(f"  {hex_part:<48}  {ascii_part}")

    return "\n".join(lines)


def format_variables(response: dict, **kwargs) -> str:
    """Format function variables as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})

    # Javalin server shape: {function: {name, address}, variables: [{name, type,
    # isParameter, storage, source}]}. Older builds: functionName/parameters/localVariables.
    fn = result.get("function")
    if isinstance(fn, dict):
        fn_name = fn.get("name", "???")
        variables = result.get("variables", [])
        params = [v for v in variables if v.get("isParameter")]
        locals_list = [v for v in variables if not v.get("isParameter")]
        type_key = "type"
    else:
        fn_name = result.get("functionName", "???")
        params = result.get("parameters", [])
        locals_list = result.get("localVariables", [])
        type_key = "dataType"

    lines = [f"Variables for {fn_name}:"]

    if params:
        lines.append(f"\nParameters ({len(params)}):")
        for p in params:
            storage = p.get('storage', '')
            lines.append(f"  {p.get(type_key, '?'):<20} {p.get('name', '?'):<20} {storage}")

    if locals_list:
        lines.append(f"\nLocal variables ({len(locals_list)}):")
        for v in locals_list:
            storage = v.get('storage', '')
            source = v.get('source', '')
            suffix = f"  [{source}]" if source == "decompiler" else ""
            lines.append(f"  {v.get(type_key, '?'):<20} {v.get('name', '?'):<20} {storage}{suffix}")

    if not params and not locals_list:
        lines.append("  (no variables)")

    return "\n".join(lines)


def format_callgraph(response: dict, **kwargs) -> str:
    """Format call graph as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})

    # Server shape: {root: {name, address, ...}, depth, direction,
    #                callers: [{function: {...}, callers: [...]}],
    #                callees: [{function: {...}, callees: [...]}]}
    root = result.get("root")
    if not isinstance(root, dict):
        return "No call graph data returned."

    root_name = root.get("name", "???")
    root_addr = root.get("address", "")
    depth = result.get("depth", "?")

    def render_tree(nodes, child_key, indent=1, budget=None):
        if budget is None:
            budget = [200]  # total line budget across the whole tree
        out = []
        if not isinstance(nodes, list):
            return out
        for node in nodes:
            if budget[0] <= 0:
                out.append(f"{'  ' * indent}...")
                break
            if not isinstance(node, dict):
                continue
            fn = node.get("function", {})
            name = fn.get("name", "???")
            addr = fn.get("address", "")
            out.append(f"{'  ' * indent}{name}  {addr}")
            budget[0] -= 1
            out.extend(render_tree(node.get(child_key), child_key, indent + 1, budget))
        return out

    lines = [f"Call graph for {root_name} ({root_addr}), depth {depth}:"]

    callers = result.get("callers")
    if callers is not None:
        lines.append("")
        lines.append(f"Callers ({len(callers)}):")
        lines.extend(render_tree(callers, "callers") or ["  (none)"])

    callees = result.get("callees")
    if callees is not None:
        lines.append("")
        lines.append(f"Callees ({len(callees)}):")
        lines.extend(render_tree(callees, "callees") or ["  (none)"])

    return "\n".join(lines)


def format_dataflow(response: dict, **kwargs) -> str:
    """Format data flow analysis as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    steps = result.get("steps", [])

    if not steps:
        return "No data flow steps found."

    lines = [f"Data Flow ({len(steps)} steps):", ""]

    for i, step in enumerate(steps, 1):
        addr = step.get("address", step.get("to", step.get("from", "???")))
        # Server steps carry instruction text + containing function + reference list.
        instr = step.get("instruction", step.get("description", step.get("label", "")))
        fn = step.get("function", "")
        fn_part = f"  [{fn}]" if fn else ""
        lines.append(f"  {i:>2}. {addr}  {instr}{fn_part}")
        for ref in step.get("references", [])[:8]:
            lines.append(f"        {ref.get('type', '?'):<14} {ref.get('from', '?')} -> {ref.get('to', '?')}")

    return "\n".join(lines)


def _xref_line(xref: dict) -> str:
    """One cross-reference, as a line of text."""
    from_addr = xref.get("fromAddress") or xref.get("from_addr", "???")
    to_addr = xref.get("toAddress") or xref.get("to_addr", "")
    ref_type = xref.get("refType", "???")
    from_func = xref.get("fromFunction") or ""
    if isinstance(from_func, dict):
        from_func = from_func.get("name", "")

    line = f"{from_addr}"
    if to_addr:
        line += f" -> {to_addr}"
    line += f"  {ref_type:<18}"
    if from_func:
        line += f"  from {from_func}"
    return line


def format_batch_decompile(response: dict, **kwargs) -> str:
    """Format a batch decompilation as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    if not isinstance(items, list):
        return "No decompilation results returned."

    done = [i for i in items if isinstance(i, dict) and i.get("success")]
    failed = [i for i in items if isinstance(i, dict) and not i.get("success")]

    lines = [f"Batch decompile ({len(done)} of {len(items)} succeeded):", ""]

    for item in done:
        name = item.get("functionName") or item.get("function_name") or "???"
        address = item.get("functionAddress") or item.get("function_address") or ""
        code = item.get("decompilation") or ""
        lines.append(f"=== {name}  {address}  ({len(code.splitlines())} lines) ===")
        lines.append(code.rstrip())
        lines.append("")

    if failed:
        lines.append("Failed:")
        for item in failed:
            name = item.get("functionName") or item.get("function_name") or "???"
            reason = item.get("errorMessage") or item.get("error_message") or "unknown error"
            lines.append(f"  {name}: {reason}")

    return "\n".join(lines)


def format_xrefs_by_name(response: dict, name: str | None = None, **kwargs) -> str:
    """Format the references to a name as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return "No references found."

    symbols = result.get("symbols") or []
    references = result.get("references") or []
    total = result.get("total", len(references))
    label = result.get("name") or name or "?"

    lines = [f"References to '{label}' ({len(references)} of {total}):", ""]

    for symbol in symbols:
        if not isinstance(symbol, dict):
            continue
        lines.append(f"  symbol: {symbol.get('name', '???')}  {symbol.get('address', '')}"
                     f"  {symbol.get('type', '')}")

    if not references:
        lines.append("  (no references)")

    for xref in references:
        if isinstance(xref, dict):
            lines.append("  " + _xref_line(xref))

    return "\n".join(lines)


def format_address_context(response: dict, **kwargs) -> str:
    """Format what an address is, as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return "No address context returned."

    address = result.get("address", "???")
    symbol = result.get("symbol") or {}
    function = result.get("function") or {}
    data = result.get("data") or {}
    instruction = result.get("instruction") or {}

    lines = [f"Address {address} ({result.get('addressSpace', '?')}):"]

    if symbol:
        lines.append(f"  symbol:   {symbol.get('name', '???')}  ({symbol.get('type', '')})")

    if function:
        lines.append(f"  function: {function.get('name', '???')}  {function.get('address', '')}")
        signature = function.get("signature")
        if signature:
            lines.append(f"            {signature}")

    if instruction:
        lines.append(f"  code:     {instruction.get('address', '')}  "
                     f"{instruction.get('bytes', '')}  "
                     f"{instruction.get('mnemonic', '')} {instruction.get('operands', '')}")

    if data:
        label = data.get("label") or ""
        lines.append(f"  data:     {data.get('dataType', '???')}  "
                     f"len={data.get('length', '?')}  {label}")

    comment = result.get("comment")
    if comment:
        lines.append(f"  comment:  {comment}")

    eol_comment = result.get("eolComment")
    if eol_comment:
        lines.append(f"  eol:      {eol_comment}")

    xrefs_to = result.get("xrefsTo") or []
    xrefs_from = result.get("xrefsFrom") or []

    lines.append(f"  referenced by ({len(xrefs_to)}):")
    for xref in xrefs_to:
        if isinstance(xref, dict):
            lines.append("    " + _xref_line(xref))

    lines.append(f"  references ({len(xrefs_from)}):")
    for xref in xrefs_from:
        if isinstance(xref, dict):
            lines.append("    " + _xref_line(xref))

    return "\n".join(lines)


def format_call_path(response: dict, **kwargs) -> str:
    """Format a call path as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return "No call path returned."

    source = result.get("from") or {}
    target = result.get("to") or {}
    source_name = source.get("name", "???")
    target_name = target.get("name", "???")

    if not result.get("found"):
        reason = result.get("reason") or "no path found"
        return f"No call path from {source_name} to {target_name}: {reason}"

    path = result.get("path") or []
    lines = [f"Call path from {source_name} to {target_name} "
             f"({result.get('depth', '?')} hop(s), "
             f"{result.get('visited', '?')} function(s) explored):", ""]

    for index, fn in enumerate(path):
        if not isinstance(fn, dict):
            continue
        arrow = "  " if index == 0 else "-> "
        lines.append(f"  {arrow}{fn.get('name', '???')}  {fn.get('address', '')}")

    return "\n".join(lines)


def _page_note(response: dict, items: list) -> str:
    """The note that says the list is one page of a longer one.

    A page that is not the whole list has to say so: "Callers (100)" reads
    as "there are 100" when there are two hundred and fifty.
    """
    meta = response.get("meta")
    if not isinstance(meta, dict):
        return ""
    total = meta.get("total")
    if not isinstance(total, int) or total <= len(items):
        return ""
    return (f"There are {total} in total - this page holds {len(items)}. "
            f"Ask for the rest with offset and limit.")


def format_callers(response: dict, **kwargs) -> str:
    """Format the callers of a function as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    if not isinstance(items, list):
        return "No callers found."

    if not items:
        return "Nobody calls it."

    lines = [f"Callers ({len(items)}):", ""]
    note = _page_note(response, items)
    if note:
        lines.insert(1, note)
    for item in items:
        if not isinstance(item, dict):
            continue
        lines.append(f"  {item.get('name', '???')}  {item.get('address', '')}")
        signature = item.get("signature")
        if signature:
            lines.append(f"    {signature}")

    return "\n".join(lines)


def format_callees(response: dict, **kwargs) -> str:
    """Format the callees of a function as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    if not isinstance(items, list):
        return "No callees found."

    if not items:
        return "It calls nothing."

    lines = [f"Callees ({len(items)}):", ""]
    note = _page_note(response, items)
    if note:
        lines.insert(1, note)
    for item in items:
        if not isinstance(item, dict):
            continue
        lines.append(f"  {item.get('name', '???')}  {item.get('address', '')}")
        signature = item.get("signature")
        if signature:
            lines.append(f"    {signature}")

    return "\n".join(lines)


def format_function_analysis(response: dict, **kwargs) -> str:
    """Format everything about one function as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return "Nothing to analyse."

    function = result.get("function") or {}
    lines = [f"{function.get('name', '???')}  {function.get('address', '')}"]

    signature = function.get("signature")
    if signature:
        lines.append(f"  {signature}")

    code = result.get("decompilation")
    if code:
        lines.append("")
        lines.append(code.rstrip())
    else:
        reason = result.get("decompileError")
        lines.append("")
        lines.append(f"(no decompilation{f': {reason}' if reason else ''})")

    for label, key in (("Callers", "callers"), ("Callees", "callees"), ("References", "xrefs")):
        items = result.get(key) or []
        lines.append("")
        lines.append(f"{label} ({len(items)}):")
        for item in items:
            if not isinstance(item, dict):
                continue
            if key == "xrefs":
                lines.append("  " + _xref_line(item))
            else:
                lines.append(f"  {item.get('name', '???')}  {item.get('address', '')}")

    return "\n".join(lines)


def format_overview(response: dict, **kwargs) -> str:
    """Format the overview of the loaded binary as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return "No overview available."

    program = result.get("program") or {}
    statistics = result.get("statistics") or {}

    lines = [f"{program.get('name', '?')}"]
    if program.get("path"):
        lines.append(f"  path:     {program['path']}")
    lines.append(f"  language: {program.get('language', '?')}")
    lines.append(f"  base:     {program.get('imageBase', '?')}")

    counts = []
    if statistics.get("functions") is not None:
        counts.append(f"{statistics['functions']} functions")
    if statistics.get("symbols") is not None:
        counts.append(f"{statistics['symbols']} symbols")
    if statistics.get("imports") is not None:
        counts.append(f"{statistics['imports']} imports")
    if statistics.get("memoryBlocks") is not None:
        counts.append(f"{statistics['memoryBlocks']} blocks")
    if counts:
        lines.append(f"  holds:    {', '.join(counts)}")

    segments = result.get("segments") or []
    if segments:
        lines.append("")
        lines.append(f"Segments ({len(segments)}):")
        for segment in segments:
            if not isinstance(segment, dict):
                continue
            lines.append(f"  {segment.get('name', '?'):<10} {segment.get('start', '?')}"
                         f" - {segment.get('end', '?')}  {segment.get('size', '?')} bytes")

    imports = result.get("imports") or []
    if imports:
        lines.append("")
        lines.append(f"Imports ({len(imports)}):")
        for item in imports:
            if isinstance(item, dict):
                lines.append(f"  {item.get('name', '?')}")

    return "\n".join(lines)


def format_structs_list(response: dict, offset: int = 0, **kwargs) -> str:
    """Format struct list as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Structs ({offset+1}-{offset+len(items)} of {total}):", ""]

    for s in items:
        name = s.get("name", "???")
        size = s.get("size", 0)
        fields = s.get("fieldCount", s.get("numFields", "?"))
        lines.append(f"  {name:<40} {size:>6} bytes  {fields} fields")

    return "\n".join(lines)


def format_struct_info(response: dict, **kwargs) -> str:
    """Format struct details as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if isinstance(result, list):
        result = result[0] if result else {}

    name = result.get("name", "???")
    size = result.get("size", 0)
    fields = result.get("fields", [])

    lines = [f"Struct: {name} ({size} bytes)", ""]

    if fields:
        lines.append(f"Fields ({len(fields)}):")
        for f in fields:
            foffset = f.get("offset", 0)
            fname = f.get("name", "???")
            ftype = f.get("type", "???")
            fsize = f.get("length", f.get("size", "?"))  # StructFieldDto field is 'length'
            lines.append(f"  +{foffset:<4} {ftype:<20} {fname:<20} ({fsize} bytes)")
    else:
        lines.append("  (no fields)")

    return "\n".join(lines)


def format_project_info(response: dict, **kwargs) -> str:
    """Format project info as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    name = result.get("name", "???")
    location = result.get("location", "???")
    file_count = result.get("fileCount", "?")

    return f"Project: {name}\nLocation: {location}\nFiles: {file_count}"


def format_project_files(response: dict, **kwargs) -> str:
    """Format project files as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    lines = [f"Project files ({len(items)}):", ""]

    for f in items:
        path = f.get("path", f.get("name", "???"))
        ftype = "DIR" if f.get("isFolder") else "   "
        lines.append(f"  {ftype}  {path}")

    return "\n".join(lines)


def format_simple_result(response: dict, success_msg: str = "Done", **kwargs) -> str:
    """Format a simple success/error response"""
    if not response.get("success", False):
        return format_error(response)
    return success_msg


def format_generic_dict(response: dict, **kwargs) -> str:
    """Format a dictionary result as key-value pairs"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)

    lines = []
    for k, v in result.items():
        if k == "_links" or k == "success" or k == "timestamp":
            continue
        lines.append(f"{k}: {v}")
    return "\n".join(lines)


def format_generic_list(response: dict, **kwargs) -> str:
    """Format a list result as plain text lines"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    if not isinstance(items, list):
        return str(items)

    if not items:
        return "No items found."

    lines = []
    for item in items:
        if isinstance(item, dict):
            # Try to find a name or description field
            label = item.get("name") or item.get("path") or item.get("id") or str(item)
            lines.append(f"  {label}")
        else:
            lines.append(f"  {item}")
    return "\n".join(lines)


def format_classes_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format classes list as text"""
    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Classes ({offset+1}-{offset+len(items)} of {total}):", ""]

    for c in items:
        name = c.get("name", "???")
        namespace = c.get("namespace", "")
        simple = c.get("simpleName", name)
        if namespace and namespace != "default":
            lines.append(f"  {simple}  ({namespace})")
        else:
            lines.append(f"  {simple}")

    return "\n".join(lines)


def format_symbols_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format symbols list as text"""
    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Symbols ({offset+1}-{offset+len(items)} of {total}):", ""]

    for s in items:
        addr = s.get("address", "???")
        name = s.get("name", "???")
        stype = s.get("type", "")
        primary = " *" if s.get("isPrimary") else ""
        lines.append(f"  {addr}  {stype:<12}  {name}{primary}")

    return "\n".join(lines)


def format_imports_exports(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format imports/exports list as text"""
    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Entries ({offset+1}-{offset+len(items)} of {total}):", ""]

    for item in items:
        addr = item.get("address", "???")
        name = item.get("name", "???")
        lines.append(f"  {addr}  {name}")

    return "\n".join(lines)


def format_segments_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format segments list as text"""
    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Segments ({offset+1}-{offset+len(items)} of {total}):", ""]

    for seg in items:
        name = seg.get("name", "???")
        start = seg.get("start", "???")
        end = seg.get("end", "???")
        size = seg.get("size", 0)
        # MemoryBlockDto serializes isRead/isWrite/isExecute/isInitialized.
        perms = ""
        perms += "R" if seg.get("isRead", seg.get("readable")) else "-"
        perms += "W" if seg.get("isWrite", seg.get("writable")) else "-"
        perms += "X" if seg.get("isExecute", seg.get("executable")) else "-"
        init = "init" if seg.get("isInitialized", seg.get("initialized")) else "uninit"
        lines.append(f"  {name:<16}  {start}-{end}  {size:>8} bytes  {perms}  {init}")

    return "\n".join(lines)


def format_namespaces_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format namespaces list as text"""
    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Namespaces ({offset+1}-{offset+len(items)} of {total}):", ""]

    for ns in items:
        if isinstance(ns, str):
            lines.append(f"  {ns}")
        else:
            lines.append(f"  {ns.get('name', '???')}")

    return "\n".join(lines)


def format_variables_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format variables list as text"""
    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Variables ({offset+1}-{offset+len(items)} of ~{total}):", ""]

    for v in items:
        addr = v.get("address", "???")
        name = v.get("name", "???")
        vtype = v.get("type", "")
        dtype = v.get("dataType", "")
        func = v.get("function", "")
        loc = f"  [{func}]" if func else ""
        lines.append(f"  {addr}  {vtype:<10}  {dtype:<16}  {name}{loc}")

    return "\n".join(lines)


def format_datatypes_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format datatypes list as text"""
    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Data Types ({offset+1}-{offset+len(items)} of {total}):", ""]

    for dt in items:
        name = dt.get("name", "???")
        kind = dt.get("kind", "")
        category = dt.get("category", "/")
        length = dt.get("length", 0)
        extra = ""
        if kind in ("struct", "union"):
            extra = f"  ({dt.get('numComponents', 0)} fields)"
        elif kind == "enum":
            extra = f"  ({dt.get('numValues', 0)} values)"
        lines.append(f"  {kind:<8}  {name:<24}  {length:>4}B  {category}{extra}")

    return "\n".join(lines)


# ================= Formatter Registry & Decorator =================

def format_scalars(response: dict, **kwargs) -> str:
    """Format scalar search results as plain text"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    meta = response.get("meta") or {}
    offset = meta.get("offset", 0)

    if not items:
        if meta.get("scanTruncated"):
            return "No scalars found (scan truncated before completing; narrow with in_function or a more specific value)"
        return "No scalars found"

    lines = [f"Scalars ({offset + 1}-{offset + len(items)}):", ""]
    for s in items:
        addr = s.get("address", "")
        hexv = s.get("hexValue", "")
        op = s.get("operandIndex", "?")
        instr = s.get("instruction", "")
        in_fn = s.get("inFunction") or "-"
        line = f"  {addr}  {hexv:<12} op{op}  {instr}  [in {in_fn}]"
        to_fn = s.get("toFunction")
        if to_fn:
            line += f"  -> calls {to_fn}"
        lines.append(line)

    if meta.get("scanTruncated"):
        lines.append("")
        lines.append("  (scan stopped early to keep the UI responsive; results may be incomplete "
                     "- narrow with in_function or a more specific value)")
    elif (response.get("_links") or {}).get("next"):
        lines.append(f"\n  ... more available (use offset={offset + len(items)})")

    return "\n".join(lines)


def format_cfg(response: dict, **kwargs) -> str:
    """Format control flow graph as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    fn_name = result.get("function", "???")
    blocks = result.get("blocks", [])
    edges = result.get("edges", [])

    lines = [
        f"CFG for {fn_name} ({result.get('address', '???')})",
        f"  {result.get('blockCount', 0)} blocks, {result.get('edgeCount', 0)} edges",
        ""
    ]

    for b in blocks:
        start = b.get("start", "")
        lines.append(f"  Block {start} - {b.get('end', '')} (size: {b.get('size', 0)})")

    if edges:
        lines.append("")
        lines.append("  Edges:")
        for e in edges:
            lines.append(f"    {e.get('from', '')} -> {e.get('to', '')}  [{e.get('type', '?')}]")

    return "\n".join(lines)


def format_pcode(response: dict, **kwargs) -> str:
    """Format pcode operations as plain text"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    fn_name = result.get("function", "???")
    ops = result.get("operations", [])

    lines = [
        f"Pcode for {fn_name} ({result.get('address', '???')})",
        f"  {result.get('opCount', 0)} operations",
        ""
    ]

    for op in ops:
        addr = op.get("address", "?")
        opcode = op.get("opcode", "?")
        output = op.get("output", "")
        inputs = ", ".join(op.get("inputs", []))

        if output:
            lines.append(f"  {addr}: {output} = {opcode} {inputs}")
        else:
            lines.append(f"  {addr}: {opcode} {inputs}")

    return "\n".join(lines)


# ================= Kuna formatters =================

def format_kuna_status(response: dict, **kwargs) -> str:
    """Format the Kuna integration status"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    state = "enabled" if result.get("enabled") else "disabled"
    binary = result.get("binary") or "not found"
    version = result.get("version")
    lines = [
        f"Kuna integration: {state} (opt-in via {result.get('source', 'unknown')})",
        f"  Binary: {binary}" + (f"  [{version}]" if version else ""),
        f"  Config: {result.get('config_file', '')}",
        f"  Work:   {result.get('work_dir', '')}",
    ]

    jobs = result.get("jobs") or []
    lines.append("")
    if jobs:
        lines.append(f"Export jobs ({len(jobs)}):")
        for job in jobs:
            reused = "  (reused)" if job.get("reused") else ""
            lines.append(f"  {job.get('id')}  {job.get('status')}  {job.get('binary')}{reused}")
    else:
        lines.append("Export jobs: none")

    exports = result.get("exports") or []
    if exports:
        lines.append("")
        lines.append(f"Exports on disk ({len(exports)}):")
        for export in exports:
            name = export.get("binary") or "unknown binary"
            streaming = "  (streaming)" if export.get("streaming") else ""
            lines.append(
                f"  {export.get('digest')}  {export.get('functions', 0)} functions  {name}{streaming}"
            )
            lines.append(f"    kuna://export/{export.get('digest')}/index.jsonl")

    return "\n".join(lines)


def format_kuna_summary(response: dict, **kwargs) -> str:
    """Format the kuna binary summary"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    summary = result.get("summary") or {}
    entry = summary.get("entry") or {}
    main = summary.get("main") or {}

    lines = [
        f"Summary for {result.get('binary', '?')}",
        f"  Functions:  {result.get('count', '?')} (total {result.get('total', '?')})",
    ]
    if entry:
        lines.append(f"  Entry:      {entry.get('name')} @ {entry.get('address_hex')}")
    if main:
        lines.append(f"  Main:       {main.get('name')} @ {main.get('address_hex')}")
    lines.append(f"  Reachable:  {summary.get('reachable_from_entry', '?')} from entry")
    lines.append(f"  No callers: {summary.get('no_callers', '?')}")
    lines.append(f"  Code bytes: {summary.get('code_bytes', '?')}")

    runtime = summary.get("runtime")
    if runtime:
        lines.append(f"  Runtime:    {runtime}")

    buckets = summary.get("size_buckets") or []
    if buckets:
        lines.append("")
        lines.append("  Size buckets:")
        for bucket in buckets:
            lines.append(f"    {bucket.get('bucket', '?'):>10}  {bucket.get('count', 0)}")

    largest = summary.get("largest") or []
    if largest:
        lines.append("")
        lines.append("  Largest functions:")
        for fn in largest[:10]:
            lines.append(
                f"    {fn.get('name', '?'):<28} {fn.get('size', 0):>7} bytes  @ {fn.get('address_hex', '?')}"
            )

    warnings = result.get("warnings") or []
    if warnings:
        lines.append("")
        lines.append("  Warnings:")
        for warning in warnings:
            lines.append(f"    {warning}")

    return "\n".join(lines)


def format_kuna_functions(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str:
    """Format the kuna function list"""
    if not response.get("success", False):
        return format_error(response)

    items = response.get("result", [])
    total = _list_total(response, items)

    lines = [f"Functions ({offset + 1}-{offset + len(items)} of {total}):", ""]
    for fn in items:
        lines.append(
            f"  {fn.get('address_hex', '???'):<18} {fn.get('name', '???'):<32} {fn.get('size', 0):>7}B"
        )

    if offset + len(items) < total:
        lines.append(f"\n  ... {total - offset - len(items)} more (use offset={offset + limit})")

    return "\n".join(lines)


def format_kuna_decompile(response: dict, **kwargs) -> str:
    """Format a kuna decompilation"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    functions = result.get("functions") or []
    if not functions:
        return f"Kuna returned no function (count={result.get('count', 0)})"

    fn = functions[0]
    lines = [
        f"{fn.get('name', '?')} @ {fn.get('address_hex', '?')} ({fn.get('size', 0)} bytes)",
        "",
    ]

    code = fn.get("code") or ""
    max_lines = kwargs.get("max_lines")
    if code and max_lines:
        code = "\n".join(code.splitlines()[:max_lines])

    if fn.get("error"):
        lines.append(f"// kuna error: {fn['error']}")
    lines.append(code or "// no output")

    return "\n".join(lines)


def format_kuna_disassemble(response: dict, **kwargs) -> str:
    """Format a kuna disassembly"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    target = result.get("target") or {}
    lines = [
        f"Disassembly of {target.get('name', '?')} "
        f"({result.get('start_hex', '?')}-{result.get('end_hex', '?')}), "
        f"{result.get('count', 0)} instructions, {result.get('bytes', 0)} bytes",
        "",
    ]

    for instruction in result.get("instructions", []):
        lines.append(
            f"  {instruction.get('address_hex', '?'):<18} "
            f"{instruction.get('bytes', ''):<30} {instruction.get('text', '')}"
        )

    if result.get("truncated"):
        lines.append("  (output truncated)")

    return "\n".join(lines)


def format_kuna_read(response: dict, **kwargs) -> str:
    """Format a kuna byte read as a hex dump"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    lines = [
        f"Bytes at {result.get('start_hex', '?')} ({result.get('bytes', 0)} bytes):",
        "",
    ]

    for row in result.get("rows", []):
        lines.append(
            f"  {row.get('address_hex', '?'):<18} {row.get('bytes', ''):<34} {row.get('ascii', '')}"
        )

    return "\n".join(lines)


def format_kuna_strings(response: dict, **kwargs) -> str:
    """Format a kuna string search"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    strings = result.get("strings", [])
    total = result.get("count", len(strings))

    lines = [f"Strings matching /{result.get('filter', '')}/ ({len(strings)} of {total}):", ""]
    for entry in strings:
        text = str(entry.get("text", "")).replace("\n", "\\n")
        lines.append(
            f"  {entry.get('address_hex', '?'):<18} {text!r}  "
            f"[{entry.get('section', '?')}]  xrefs: {entry.get('xrefs_count', 0)}"
        )
        functions = entry.get("functions") or []
        if functions:
            names = ", ".join(fn.get("name", "?") for fn in functions[:3])
            if len(functions) > 3:
                names += f" (+{len(functions) - 3} more)"
            lines.append(f"      -> {names}")

    return "\n".join(lines)


def format_kuna_crypto(response: dict, **kwargs) -> str:
    """Format a kuna crypto constant scan"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    constants = result.get("constants", [])

    lines = [f"Crypto constants in {result.get('binary', '?')} ({len(constants)}):", ""]
    for entry in constants:
        detail = " ".join(str(part) for part in (entry.get("kind"), entry.get("layout")) if part)
        lines.append(
            f"  {entry.get('algorithm', '?'):<10} {entry.get('name', '')}"
            f"  @ {entry.get('address_hex', '?')}  [{entry.get('section', '?')}]"
        )
        if detail:
            lines.append(f"      {detail}  xrefs: {entry.get('xrefs_count', 0)}")
        for fn in (entry.get("functions") or [])[:5]:
            lines.append(f"      -> {fn.get('name', '?')} @ {fn.get('address_hex', '?')}")

    return "\n".join(lines)


def format_kuna_xrefs(response: dict, **kwargs) -> str:
    """Format kuna cross-references"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    target = result.get("target") or {}
    xrefs = result.get("xrefs", [])

    lines = [
        f"Cross-references {result.get('direction', '?')} {target.get('name', '?')} ({len(xrefs)}):",
        "",
    ]
    for xref in xrefs:
        lines.append(
            f"  {xref.get('address_hex', '?'):<18} {xref.get('kind', '?'):<6} {xref.get('instruction', '')}"
        )

    return "\n".join(lines)


def format_kuna_unpack(response: dict, **kwargs) -> str:
    """Format a kuna unpack result"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    output = result.get("output", result.get("unpacked", result.get("path", "?")))
    return f"Unpacked {result.get('binary', '?')}\n  Output: {output}"


def format_kuna_export_start(response: dict, **kwargs) -> str:
    """Format the start of a kuna export job"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    job_id = result.get("id", "?")
    if result.get("reused"):
        return "\n".join([
            f"Export reused (job {job_id})",
            f"  Binary: {result.get('binary')}",
            f"  Dir:    {result.get('dir')}",
            f"  Status: {result.get('status')}",
            f"  Functions: {result.get('functions', 0)} ({result.get('failed', 0)} failed)",
            "",
            "The export was already there, so the binary was not analysed again.",
            f"Read it with kuna_export_read(job_id='{job_id}', function='<name>'),",
            "or as the resources kuna://export/{digest}/index.jsonl and",
            "kuna://export/{digest}/{function}.c.",
        ])
    return "\n".join([
        f"Export job {job_id} started",
        f"  Binary: {result.get('binary')}",
        f"  Dir:    {result.get('dir')}",
        f"  Status: {result.get('status')}",
        "",
        f"Poll it with kuna_export_status(job_id='{job_id}').",
    ])


def format_kuna_export_status(response: dict, **kwargs) -> str:
    """Format the status of a kuna export job"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    lines = [
        f"Export job {result.get('id', '?')}",
        f"  Binary: {result.get('binary')}",
        f"  Dir:    {result.get('dir')}",
        f"  Status: {result.get('status')}",
    ]
    if result.get("finished_at"):
        lines.append(f"  Ended:  {result.get('finished_at')}")
    if result.get("returncode") is not None:
        lines.append(f"  Exit:   {result.get('returncode')}")
    if result.get("error"):
        lines.append(f"  Error:  {result.get('error')}")

    streaming = result.get("streaming")
    if streaming:
        lines.append(f"  Phase:  {streaming.get('phase', '?')}")
        if streaming.get("counts"):
            lines.append(f"  Counts: {streaming.get('counts')}")
        if streaming.get("error"):
            lines.append(f"  Failed: {streaming.get('error')}")

    return "\n".join(lines)


def format_kuna_export_read(response: dict, **kwargs) -> str:
    """Format a read from a kuna export"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    artifact = result.get("artifact", "?")

    functions = result.get("functions")
    if functions is not None:
        lines = [
            f"Exported functions ({result.get('total', len(functions))}):",
            "",
        ]
        for record in functions:
            error = f"  ERROR: {record.get('error')}" if record.get("error") else ""
            lines.append(
                f"  {record.get('addr', '?'):<18} {record.get('name', '?'):<32} "
                f"{record.get('size', 0):>7}B{error}"
            )
        return "\n".join(lines)

    header = f"{artifact} for {result.get('function') or result.get('binary', '?')}"
    return f"{header}\n\n{result.get('text', '')}"


# ================= x64dbg formatters =================

def format_x64dbg_status(response: dict, **kwargs) -> str:
    """Format the state of the x64dbg MCP server"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    lines = [
        f"x64dbg MCP server: reachable at {result.get('host')}:{result.get('port')}",
        f"  Tools: {result.get('tools', 0)}",
    ]
    modules = result.get("modules") or []
    if modules:
        lines.append(f"  Modules ({len(modules)}):")
        for module in modules:
            lines.append(
                f"    {hex(module.get('base', 0))}  {hex(module.get('size', 0))}  "
                f"{module.get('path')}"
            )
    else:
        lines.append("  Modules: none loaded (no debug session?)")
    if result.get("debug_state"):
        lines.append(f"  State: {result['debug_state']}")
    return "\n".join(lines)


def format_x64dbg_tools(response: dict, **kwargs) -> str:
    """Format the x64dbg tool catalogue"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    tools = result.get("tools") or []
    lines = [f"x64dbg tools ({result.get('count', len(tools))}):", ""]
    for tool in tools:
        description = str(tool.get("description") or "").split("\n")[0]
        if len(description) > 110:
            description = description[:107] + "..."
        lines.append(f"  {tool.get('name')}")
        if description:
            lines.append(f"    {description}")
    lines.append("")
    lines.append("Call one with x64dbg_call(tool='<name>', tool_arguments='{\"param\": \"value\"}').")
    lines.append("The arguments go as one piece of JSON text: a client that flattens a nested")
    lines.append("object turns every value into a string.")
    return "\n".join(lines)


def format_x64dbg_call(response: dict, **kwargs) -> str:
    """Format the result of a call to an x64dbg tool"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    return f"{result.get('tool')}\n\n{result.get('text', '')}"


def format_x64dbg_target(response: dict, **kwargs) -> str:
    """Format the correlation between the Ghidra program and the x64dbg session"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    return "\n".join([
        "Ghidra and x64dbg agree on this binary:",
        f"  Binary:     {result.get('binary')}",
        f"  Image base: {result.get('image_base') and hex(result['image_base'])}  (Ghidra, in the file)",
        f"  Module base:{result.get('module_base') and hex(result['module_base'])}  (x64dbg, in the process)",
        f"  Delta:      {result.get('delta') and hex(result['delta'])}",
        "",
        "A static address becomes a runtime one with:",
        "  runtime = static - image_base + module_base",
    ])


def format_x64dbg_breakpoint_at(response: dict, **kwargs) -> str:
    """Format the result of setting a breakpoint on a static address"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    return "\n".join([
        f"Breakpoint set at {result.get('runtime_address')} "
        f"(static {result.get('static_address')})",
        f"  Binary:     {result.get('binary')}",
        f"  Image base: {result.get('image_base')}",
        f"  Module base:{result.get('module_base')}",
        "",
        result.get("text", ""),
    ])


def format_x64dbg_go_to(response: dict, **kwargs) -> str:
    """Format the result of moving the instruction pointer to a static address"""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    return "\n".join([
        f"Runtime address {result.get('runtime_address')} "
        f"(static {result.get('static_address')})",
        f"  Binary: {result.get('binary')}",
        "",
        result.get("text", ""),
    ])


# ================= IDA Pro formatters =================


def format_ida_result(response: dict, **kwargs) -> str:
    """Format an IDA Pro MCP response dictionary."""
    if not isinstance(response, dict) or not response.get("success", False):
        return format_error(response)
    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    asm_root = result.get("asm") if isinstance(result.get("asm"), dict) else {}

    def _overflow_line() -> Optional[str]:
        if result.get("truncated") or asm_root.get("truncated"):
            dl = f" ({result.get('download_url')})" if result.get("download_url") else ""
            return f"  [truncated{dl}; re-run with fetch_full=True]"
        return None

    def _safe_int(val: Any, default: int = 0) -> int:
        if val is None or isinstance(val, bool):
            return default
        try:
            return int(val)
        except (TypeError, ValueError):
            return default

    def _next_cursor() -> tuple[Any, bool, bool]:
        cursor = result.get("cursor")
        if not isinstance(cursor, dict) and isinstance(asm_root.get("cursor"), dict):
            cursor = asm_root.get("cursor")
        cancelled = isinstance(cursor, dict) and bool(cursor.get("cancelled"))
        more = isinstance(cursor, dict) and cursor.get("more") is True
        cur_offset = _safe_int(kwargs.get("offset"), 0)
        if isinstance(cursor, dict) and cursor.get("done") is True:
            nxt = None
        else:
            raw_nxt = cursor.get("next") if isinstance(cursor, dict) and cursor.get("next") is not None else None
            if raw_nxt is None:
                raw_nxt = result.get("next_offset") if result.get("next_offset") is not None else asm_root.get("next_offset")
            nxt = None
            if raw_nxt is not None and not isinstance(raw_nxt, bool):
                try:
                    parsed_nxt = int(raw_nxt)
                    if parsed_nxt > cur_offset:
                        nxt = parsed_nxt
                except (TypeError, ValueError):
                    nxt = None
        done_false = isinstance(cursor, dict) and cursor.get("done") is False
        done_true = isinstance(cursor, dict) and cursor.get("done") is True
        incomplete = (done_false or (more and not done_true)) and nxt is None and not cancelled
        return nxt, cancelled, incomplete

    def _next_call(tool_name: str, **call_args: Any) -> str:
        params: Dict[str, Any] = {k: v for k, v in call_args.items() if v is not None}
        if kwargs.get("fetch_full"):
            params["fetch_full"] = True
        if kwargs.get("ida_port") is not None:
            params["ida_port"] = kwargs["ida_port"]
        if kwargs.get("ida_url"):
            params["ida_url"] = kwargs["ida_url"]
        arg_text = ", ".join(
            f"{k}={'True' if v else 'False'}" if isinstance(v, bool) else f"{k}={json.dumps(v)}"
            for k, v in params.items()
        )
        return f"Next: {tool_name}({arg_text})"

    if "tool" in result and "data" in result:
        body = json.dumps(result.get("data"), indent=2, default=str)
        hdr = f"IDA tool {result.get('tool')}:"
        if result.get("truncated"):
            hdr += " [truncated]"
        lines = [hdr, body]
        if (note := _overflow_line()):
            lines.append(note)
        return "\n".join(lines)

    if "code" in result and "addr" in result:
        nxt, cancelled, incomplete = _next_cursor()
        tgt = result.get("addr") or kwargs.get("target") or "?"
        header = f"Hex-Rays decompilation: {tgt}"
        if result.get("truncated"):
            header += " (truncated)"
            if result.get("download_url"):
                header += f" [download: {result.get('download_url')}]"
        elif nxt is not None or cancelled or incomplete:
            header += " (partial)"
        parts = [f"{header}\n\n{result.get('code') or ''}"]
        if nxt is not None and tgt != "?":
            inc_addrs = False if kwargs.get("include_addresses") is False else None
            max_lines_arg = kwargs.get("max_lines")
            if max_lines_arg == 500:
                max_lines_arg = None
            parts.append(f"Next offset: {nxt}")
            parts.append(_next_call(
                "ida_decompile",
                target=tgt,
                include_addresses=inc_addrs,
                max_lines=max_lines_arg,
                offset=nxt,
            ))
        elif nxt is not None:
            parts.append(f"Next offset: {nxt}")
        if cancelled:
            parts.append("  [query cancelled early before completion]")
        elif incomplete:
            parts.append("  [pagination stopped early before completion]")
        if (note := _overflow_line()):
            parts.append(note)
        return "\n".join(parts)

    if ("lines" in result or "asm" in result) and "addr" in result:
        fn_name = result.get("name") or asm_root.get("name") or ""
        lines = _ida_format_disasm_lines(result)
        nxt, cancelled, incomplete = _next_cursor()
        is_trunc = bool(result.get("truncated") or asm_root.get("truncated"))
        tgt = result.get("addr") or kwargs.get("target") or "?"
        header = f"IDA disassembly: {tgt} ({fn_name})"
        if is_trunc:
            header += " (truncated)"
            if result.get("download_url"):
                header += f" [download: {result.get('download_url')}]"
        elif nxt is not None or cancelled or incomplete:
            header += " (partial; more instructions available)"
        out_lines = [header, "", *(lines if lines else ["(no instructions returned)"])]
        if nxt is not None and tgt != "?":
            max_insns = kwargs.get("max_instructions")
            if max_insns == 200:
                max_insns = None
            out_lines.append(f"Next offset: {nxt}")
            out_lines.append(_next_call(
                "ida_disasm",
                target=tgt,
                max_instructions=max_insns,
                offset=nxt,
            ))
        elif nxt is not None:
            out_lines.append(f"Next offset: {nxt}")
        if cancelled:
            out_lines.append("  [query cancelled early before completion]")
        elif incomplete:
            out_lines.append("  [pagination stopped early before completion]")
        if (note := _overflow_line()):
            out_lines.append(note)
        return "\n".join(out_lines)

    if "renames" in result and "matched_functions" in result:
        summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
        applied = bool(result.get("applied"))
        results = result.get("results") if isinstance(result.get("results"), dict) else {}
        failed_count = _safe_int(results.get("failed"), 0) if applied else 0
        tag = ("applied with failures" if failed_count else "applied") if applied else "dry-run preview"
        prefix = "planned — " if applied else ""
        lines = [
            f"IDA sync ({result.get('direction')}): {tag}",
            f"  {prefix}matched: {summary.get('matched_functions', 0)}, "
            f"renames: {summary.get('renames', 0)}, "
            f"comments: {summary.get('comments', 0)}, "
            f"signatures: {summary.get('signatures', 0)}, "
            f"conflicts: {summary.get('conflicts', 0)}",
        ]
        if applied:
            lines.append(
                f"  applied: {results.get('applied_renames', 0)} rename(s), "
                f"{results.get('applied_comments', 0)} comment(s), "
                f"{results.get('applied_signatures', 0)} signature(s), "
                f"{failed_count} failed"
            )
            shown_fails = 0
            for m_kind, m_key in (("rename", "renames"), ("comment", "comments"), ("signature", "signatures")):
                m_items = results.get(m_key)
                if not isinstance(m_items, list):
                    continue
                for item in m_items:
                    if isinstance(item, dict) and (
                        item.get("ok") is False or bool(str(item.get("error") or "").strip())
                    ):
                        lines.append(
                            f"  failed {m_kind} {item.get('addr') or '?'}: "
                            f"{item.get('error') or 'rejected'}"
                        )
                        shown_fails += 1
                        if shown_fails >= 20:
                            break
                if shown_fails >= 20:
                    break
            if results.get("truncated"):
                lines.append("  [truncated; mutation output limit reached]")
        if result.get("truncated") or summary.get("ghidra_truncated") or summary.get("ida_truncated"):
            lines.append("  [truncated; function listing capped by max_functions or server limit]")
        for op in (result.get("renames") or [])[:20]:
            if isinstance(op, dict):
                lines.append(
                    f"  {op.get('rva')} -> {op.get('target_addr')}: "
                    f"{op.get('old_name')} => {op.get('new_name')}"
                )
        return "\n".join(lines)

    if "health" in result and "endpoint" in result:
        health = result.get("health") if isinstance(result.get("health"), dict) else {}
        meta = result.get("metadata") if isinstance(result.get("metadata"), dict) else {}
        lines = [
            f"IDA MCP endpoint: {result.get('endpoint')}",
            f"  Status: {health.get('status')}",
            f"  Module: {meta.get('module') or health.get('module') or '?'}",
            f"  Hex-Rays ready: {health.get('hexrays_ready')}",
        ]
        if meta.get("path") or health.get("input_path") or health.get("idb_path"):
            lines.append(f"  Path: {meta.get('path') or health.get('input_path') or health.get('idb_path')}")
        if meta.get("base") or health.get("imagebase"):
            lines.append(f"  Image base: {meta.get('base') or health.get('imagebase')}")
        if meta.get("md5"):
            lines.append(f"  MD5: {meta.get('md5')}")
        if "auto_analysis_ready" in health:
            lines.append(f"  Auto-analysis ready: {health.get('auto_analysis_ready')}")
        if health.get("busy_tool"):
            lines.append(f"  Busy tool: {health.get('busy_tool')} ({health.get('busy_sec', '?')}s)")
        return "\n".join(lines)

    if "artifact" in result and "records" in result:
        recs = result.get("records") if isinstance(result.get("records"), list) else []
        hdr = f"IDA export index ({result.get('digest')}, {result.get('total', len(recs))} function(s)):"
        if result.get("truncated"):
            hdr += " [truncated]"
        out_lines = [hdr]
        for rec in recs:
            if not isinstance(rec, dict):
                continue
            flags = []
            if rec.get("c_truncated"):
                flags.append("c_truncated")
            if rec.get("asm_truncated"):
                flags.append("asm_truncated")
            flag_str = f" [{', '.join(flags)}]" if flags else ""
            out_lines.append(
                f"  {rec.get('addr', '?')}  {rec.get('name', '?')}  "
                f"c={rec.get('file_c') or '-'}  asm={rec.get('file_asm') or '-'}{flag_str}"
            )
        return "\n".join(out_lines)

    if "artifact" in result and "text" in result:
        header = f"IDA export {result.get('artifact')} ({result.get('function') or result.get('digest')})"
        if result.get("c_truncated"):
            header += " [export truncated: partial decompilation]"
        elif result.get("asm_truncated"):
            header += " [export truncated: partial disassembly]"
        if result.get("truncated"):
            header += " [truncated]"
        return f"{header}\n\n{result.get('text') or ''}"

    if "digest" in result and "reused" in result:
        status_val = result.get("status", "done")
        lines = [
            f"IDA export {result.get('digest')} (status: {status_val})",
        ]
        job_id = result.get("id")
        if job_id:
            lines.append(f"  Job ID: {job_id}")
        lines.append(f"  Directory: {result.get('dir')}")
        failed_cnt = _safe_int(result.get("failed"), 0)
        fn_line = f"  Functions: {result.get('functions', 0)} (reused: {result.get('reused')})"
        if failed_cnt:
            fn_line += f", failed: {failed_cnt}"
        lines.append(fn_line)
        if result.get("error"):
            lines.append(f"  Error: {result.get('error')}")
        if job_id and status_val == "running":
            lines.append(f'  Check status: ida_export_status(job_id="{job_id}")')
        return "\n".join(lines)

    if "jobs" in result and "exports" in result:
        jobs = result.get("jobs") if isinstance(result.get("jobs"), list) else []
        exports = result.get("exports") if isinstance(result.get("exports"), list) else []
        lines = [f"IDA export status: {len(jobs)} job(s), {len(exports)} cached export(s)"]
        for job in jobs:
            if isinstance(job, dict):
                lines.append(
                    f"  job {job.get('id', '?')}: {job.get('status', '?')} "
                    f"({job.get('digest', '?')}, functions={job.get('functions', 0)}, failed={job.get('failed', 0)})"
                )
        for exp in exports:
            if isinstance(exp, dict):
                st = "streaming" if exp.get("streaming") else "ok"
                lines.append(
                    f"  export {exp.get('digest', '?')} ({exp.get('backend', 'mcp')}): "
                    f"{exp.get('binary') or '?'} functions={exp.get('functions', 0)} failed={exp.get('failed', 0)} [{st}]"
                )
        return "\n".join(lines)

    if "instances" in result and "count" in result and isinstance(result.get("instances"), list):
        insts = result.get("instances") or []
        if not insts:
            return "No running ida-pro-mcp instances found."
        lines = [f"IDA Pro MCP instances ({len(insts)}):"]
        for inst in insts:
            if not isinstance(inst, dict):
                continue
            h = inst.get("health") if isinstance(inst.get("health"), dict) else {}
            backend_name = inst.get("backend") or h.get("backend") or "gui"
            state = h.get("status") or ("ok" if inst.get("reachable", True) else "offline")
            lines.append(
                f"  - port {inst.get('port')} ({backend_name}): "
                f"{inst.get('binary') or h.get('module') or '?'} [{state}]"
            )
        return "\n".join(lines)

    if "metadata" in result and "statistics" in result:
        meta = result.get("metadata") if isinstance(result.get("metadata"), dict) else {}
        stats = result.get("statistics") if isinstance(result.get("statistics"), dict) else {}
        fn_cnt = stats.get("total_functions", stats.get("function_count", "?"))
        str_cnt = stats.get("total_strings", stats.get("string_count", "?"))
        seg_cnt = stats.get("total_segments", stats.get("segment_count", "?"))
        lines = [
            f"IDA survey: {meta.get('module') or meta.get('path') or '?'} (MD5: {meta.get('md5') or '?'})",
            f"  Functions: {fn_cnt}  Strings: {str_cnt}  Segments: {seg_cnt}",
        ]
        entries = result.get("entrypoints") or []
        if isinstance(entries, list) and entries:
            ep_names = [str(e.get("name") or e.get("addr")) for e in entries[:10] if isinstance(e, dict)]
            if ep_names:
                lines.append("  Entrypoints: " + ", ".join(ep_names))
        if (note := _overflow_line()):
            lines.append(note)
        return "\n".join(lines)

    if "ghidra_image_base" in result and "ida_image_base" in result:
        lines = [
            f"Ghidra <-> IDA correlation ({result.get('matched_by', '?')}):",
            f"  Ghidra base: {result.get('ghidra_image_base')}  IDA base: {result.get('ida_image_base')}  Delta: {result.get('delta', '0x0')}",
        ]
        if result.get("translated_ghidra_address"):
            lines.append(f"  Ghidra address: {result['translated_ghidra_address']}")
        if result.get("translated_ida_address"):
            lines.append(f"  IDA address: {result['translated_ida_address']}")
        return "\n".join(lines)

    if "matches" in result and isinstance(result.get("matches"), list):
        matches = result.get("matches") or []
        nxt, cancelled, incomplete = _next_cursor()
        pat = kwargs.get("pattern") or result.get("query") or None
        if pat == ".*":
            pat = None
        str_limit = kwargs.get("limit")
        if str_limit == 100:
            str_limit = None
        if not matches:
            out_lines = ["No matching IDA strings."]
        else:
            out_lines = [f"IDA strings ({len(matches)}):"]
            for m in matches:
                if isinstance(m, dict):
                    out_lines.append(f"  {m.get('addr', '?')}: {m.get('string', '')}")
        if nxt is not None:
            out_lines.append(f"Next offset: {nxt}")
            out_lines.append(_next_call("ida_strings", pattern=pat, limit=str_limit, offset=nxt))
        if cancelled:
            out_lines.append("  [query cancelled early before completion]")
        elif incomplete:
            out_lines.append("  [pagination stopped early before completion]")
        if (note := _overflow_line()):
            out_lines.append(note)
        return "\n".join(out_lines)

    is_xref_payload = (
        "xrefs" in result
        or (
            "data" in result
            and isinstance(result.get("data"), list)
            and (
                "resolved_addr" in result
                or "target" in result
                or "direction" in result
                or "xref_type" in result
                or kwargs.get("direction") is not None
                or kwargs.get("xref_type") is not None
                or (result["data"] and isinstance(result["data"][0], dict) and "direction" in result["data"][0])
            )
        )
    )
    if is_xref_payload:
        items = result.get("xrefs") if isinstance(result.get("xrefs"), list) else (result.get("data") or [])
        target = result.get("addr") or result.get("resolved_addr") or result.get("target") or kwargs.get("target") or "?"
        nxt, cancelled, incomplete = _next_cursor()
        xr_dir = kwargs.get("direction")
        if xr_dir == "both":
            xr_dir = None
        xr_type = kwargs.get("xref_type")
        if xr_type == "any":
            xr_type = None
        xr_limit = kwargs.get("limit")
        if xr_limit == 100:
            xr_limit = None
        if not items:
            out_lines = [f"No IDA cross-references for {target}."]
        else:
            out_lines = [f"IDA cross-references for {target} ({len(items)}):"]
            for xr in items:
                if isinstance(xr, dict):
                    fn = xr.get("fn") or {}
                    fn_name = fn.get("name") if isinstance(fn, dict) else ""
                    addr = xr.get("addr") or xr.get("from") or "?"
                    extra = f" in {fn_name}" if fn_name else ""
                    out_lines.append(f"  [{xr.get('direction', 'to')}/{xr.get('type', '?')}] {addr}{extra}")
        if nxt is not None:
            out_lines.append(f"Next offset: {nxt}")
            if target != "?":
                out_lines.append(_next_call(
                    "ida_xrefs",
                    target=target,
                    direction=xr_dir,
                    xref_type=xr_type,
                    limit=xr_limit,
                    offset=nxt,
                ))
        if cancelled:
            out_lines.append("  [query cancelled early before completion]")
        elif incomplete:
            out_lines.append("  [pagination stopped early before completion]")
        if (note := _overflow_line()):
            out_lines.append(note)
        return "\n".join(out_lines)

    if "data" in result and isinstance(result.get("data"), list) and (
        not result["data"]
        or (isinstance(result["data"][0], dict) and ("addr" in result["data"][0] or "address" in result["data"][0]) and "name" in result["data"][0])
    ):
        items = result.get("data") or []
        nxt, cancelled, incomplete = _next_cursor()
        flt = kwargs.get("filter_pattern") or None
        fn_count = kwargs.get("count")
        if fn_count == 100:
            fn_count = None
        if not items:
            out_lines = ["No IDA functions matched."]
        else:
            out_lines = [f"IDA functions ({len(items)}):"]
            for fn in items:
                if isinstance(fn, dict):
                    fn_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address", "?")
                    out_lines.append(f"  {fn_addr}  {fn.get('name', '?')}  ({fn.get('size', '')})")
        if nxt is not None:
            out_lines.append(f"Next offset: {nxt}")
            out_lines.append(_next_call("ida_functions", offset=nxt, count=fn_count, filter_pattern=flt))
        if cancelled:
            out_lines.append("  [query cancelled early before completion]")
        elif incomplete:
            out_lines.append("  [pagination stopped early before completion]")
        if (note := _overflow_line()):
            out_lines.append(note)
        return "\n".join(out_lines)

    return json.dumps(result, indent=2, default=str)


def format_headless(response: dict, **kwargs) -> str:
    """A headless run: where it serves, and what it analyses."""
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return format_error(response)
    lines = [f"The API is serving on port {result.get('port', '?')}"]
    if result.get("binary"):
        lines.append(f"  Binary: {result.get('binary')}")
    if result.get("project"):
        lines.append(f"  Project: {result.get('project')}")
    if result.get("pid"):
        lines.append(f"  Process: {result.get('pid')}")
    if result.get("log"):
        lines.append(f"  Log: {result.get('log')}")
    return "\n".join(lines)


def format_doctor(response: dict, **kwargs) -> str:
    """The checks of the doctor, one per line."""
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return format_error(response)
    marks = {"ok": "ok", "warn": "warn", "fail": "FAIL"}
    lines = []
    for check in result.get("checks") or []:
        status = check.get("status", "")
        lines.append(f"[{marks.get(status, '?'):>4}] {check.get('name')}: {check.get('detail')}")
        if check.get("hint") and status != "ok":
            lines.append(f"         -> {check.get('hint')}")
    return "\n".join(lines)


def format_evidence(response: dict, **kwargs) -> str:
    """The findings of a ledger."""
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return format_error(response)
    findings = result.get("findings") or []
    if not findings:
        return "No findings."
    lines = []
    for finding in findings:
        lines.append(f"{finding.get('id', '')}  {str(finding.get('kind', '')):<14} "
                     f"{str(finding.get('address', '')):<14} {finding.get('name', '')}")
        if finding.get("note"):
            lines.append(f"      {finding.get('note')}")
    return "\n".join(lines)


def format_sessions(response: dict, **kwargs) -> str:
    """The sessions, and what state they are in."""
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return format_error(response)
    sessions = result.get("sessions") or []
    if not sessions:
        return "No sessions."
    lines = []
    for session in sessions:
        lines.append(f"{session.get('id', '')}  {str(session.get('state', '')):<8} "
                     f"port {session.get('port', '?')}  {session.get('name', '')}")
        if session.get("binary"):
            lines.append(f"      {session.get('binary')}")
    return "\n".join(lines)


def format_frida_result(response: dict, **kwargs) -> str:
    """Format a Frida dynamic instrumentation response."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    if "config" in result and "backend" in result:
        cfg = result.get("config") or {}
        bk = result.get("backend") or {}
        return (
            f"Frida status: enabled={cfg.get('enabled')} device={cfg.get('device', 'local')} "
            f"available={bk.get('available')} ({bk.get('detail', '')})"
        )
    if "processes" in result and isinstance(result.get("processes"), list):
        procs = result["processes"]
        lines = [f"Frida processes on {result.get('device', 'local')} ({result.get('count', len(procs))}):"]
        for p in procs[:50]:
            if isinstance(p, dict):
                lines.append(f"  {p.get('pid', '?'):>7}  {p.get('name', '?')}")
        if result.get("truncated"):
            lines.append("  [truncated]")
        return "\n".join(lines)
    if "modules" in result and isinstance(result.get("modules"), list):
        mods = result["modules"]
        lines = [f"Frida modules in {result.get('target', '?')} ({result.get('count', len(mods))}):"]
        for m in mods[:50]:
            if isinstance(m, dict):
                lines.append(f"  {m.get('base', '?')}  {m.get('name', '?')}  size={m.get('size', '?')}  {m.get('path', '')}")
        if result.get("truncated"):
            lines.append("  [truncated]")
        return "\n".join(lines)
    if "captures" in result and isinstance(result.get("captures"), list):
        items = result["captures"]
        if not items:
            return "No saved Frida captures found."
        lines = [f"Saved Frida captures ({len(items)}):"]
        for c in items:
            if isinstance(c, dict):
                lines.append(
                    f"  {c.get('id', '?')}: target={c.get('target', '?')} events={c.get('event_count', 0)} "
                    f"hooks={c.get('unique_hooks', 0)} cov={c.get('coverage_block_count', 0)}"
                )
        return "\n".join(lines)
    if "events" in result and isinstance(result.get("summary"), dict):
        sm = result["summary"]
        lines = [
            f"Frida capture {result.get('id', '?')} ({result.get('target', '?')}):",
            f"  Events: {sm.get('event_count', 0)}  Unique hooks: {sm.get('unique_hooks', 0)}  "
            f"Coverage blocks: {sm.get('coverage_block_count', 0)}  Truncated: {bool(result.get('truncated'))}",
        ]
        if result.get("path"):
            lines.append(f"  Saved: {result['path']}")
        return "\n".join(lines)
    if "only_in_a" in result and "only_in_b" in result:
        return "\n".join([
            f"Frida capture diff: {result.get('capture_a', '?')} vs {result.get('capture_b', '?')}",
            f"  Only in A: {result.get('only_in_a')}",
            f"  Only in B: {result.get('only_in_b')}",
            f"  Count deltas: {len(result.get('call_count_deltas') or [])}  Retval diffs: {len(result.get('retval_diffs') or [])}",
        ])
    if "annotations" in result and "ghidra_image_base" in result:
        anns = result.get("annotations") or []
        lines = [
            f"Frida -> Ghidra correlation ({result.get('capture_id', '?')}, base={result.get('ghidra_image_base')}):",
            f"  Matched annotations: {result.get('matched_annotations', len(anns))}  "
            f"Applied comments: {result.get('applied_comments', 0)}  Coverage blocks: {result.get('coverage_block_count', 0)}",
        ]
        for ann in anns[:20]:
            if isinstance(ann, dict):
                lines.append(f"  {ann.get('static_addr')} ({ann.get('function') or '-'}): {ann.get('comment', '')}")
        return "\n".join(lines)
    if "sha256" in result and "actual_size" in result:
        return (
            f"Frida memory dump: {result.get('address', '?')} ({result.get('actual_size', 0)} bytes, "
            f"sha256={str(result.get('sha256', ''))[:16]}...) -> {result.get('path', '?')}"
        )
    if "messages" in result:
        return f"Frida script ran on {result.get('target', '?')}: {result.get('message_count', 0)} message(s), {len(result.get('errors') or [])} error(s)."
    return json.dumps(result, indent=2, default=str)


def format_emu_result(response: dict, **kwargs) -> str:
    """Format a micro-emulator sandbox response."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    if "config" in result and "backend" in result:
        cfg = result.get("config") or {}
        bk = result.get("backend") or {}
        return (
            f"Emulator status: enabled={cfg.get('enabled')} max_steps={cfg.get('max_steps')} "
            f"available={bk.get('available')} ({bk.get('detail', '')})"
        )
    lines = [
        f"Emulation ({result.get('arch', '?')}): stop={result.get('stop_reason', '?')} "
        f"steps={result.get('steps', 0)} {result.get('return_reg', 'ret')}={result.get('return_value')}"
    ]
    if result.get("function"):
        lines.append(f"  Function: {result['function']}  comment_applied={bool(result.get('comment_applied'))}")
    for s in (result.get("decoded_strings") or [])[:20]:
        if isinstance(s, dict):
            lines.append(f"  [{s.get('encoding', 'ascii')}] {s.get('address', '?')}: {s.get('text', '')}")
    for dr in (result.get("dirty_regions") or [])[:10]:
        if isinstance(dr, dict):
            lines.append(f"  dirty {dr.get('address', '?')} ({dr.get('size', 0)}B): {dr.get('hex_preview', '')}")
    if result.get("fault"):
        lines.append(f"  Fault: {result['fault']}")
    return "\n".join(lines)


def format_tool_groups(response: dict, **kwargs) -> str:
    """The tool groups: size, loaded state, namespaces."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    if "groups" not in result:
        return str(result)
    groups = result["groups"]
    if groups and isinstance(groups[0], str):
        return "Groups loaded: " + ", ".join(groups)
    lines = [f"Tool groups ({result.get('visible_tools', '?')} of "
             f"{result.get('total_tools', '?')} tools visible)"]
    for group in groups:
        state = "loaded" if group.get("loaded") else "      "
        lines.append(f"  [{state}] {group.get('group', '?'):<10} "
                     f"{group.get('tools', 0):>3} tools  "
                     f"{', '.join(group.get('namespaces') or [])}")
    return "\n".join(lines)


def format_tool_matches(response: dict, **kwargs) -> str:
    """Search results: the tool, its group and whether it is loaded."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    matches = result.get("matches") or []
    if not matches:
        return f"No tool matches '{result.get('query', '')}'."
    lines = [f"Tools matching '{result.get('query', '')}' "
             f"({len(matches)}):"]
    for match in matches:
        state = "loaded" if match.get("loaded") else "hidden"
        lines.append(f"  [{state}] {match.get('name')}  "
                     f"({match.get('group')})  {match.get('summary', '')}")
    return "\n".join(lines)


def format_task_view(response: dict, **kwargs) -> str:
    """One background task: its status, elapsed time and outcome."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    lines = [
        f"Task {result.get('id', '?')}  [{result.get('status', '?')}]",
        f"  kind: {result.get('kind', '?')}  {result.get('label', '')}",
        f"  elapsed: {result.get('elapsed_seconds', '?')}s",
    ]
    if result.get("note"):
        lines.append(f"  note: {result['note']}")
    if result.get("error"):
        lines.append(f"  error: {result['error']}")
    outcome = result.get("result")
    if isinstance(outcome, dict):
        summary = outcome.get("result")
        if isinstance(summary, list):
            lines.append(f"  outcome: {len(summary)} item(s)")
        else:
            lines.append(f"  outcome: {str(summary)[:200]}")
    return "\n".join(lines)


def format_tasks_list(response: dict, **kwargs) -> str:
    """The background tasks, one line each."""
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return format_error(response)
    tasks = result.get("tasks") or []
    if not tasks:
        return "No background tasks."
    lines = []
    for task in tasks:
        lines.append(f"{task.get('id', '?')}  [{task.get('status', '?'):<9}] "
                     f"{task.get('kind', '?'):<16} {task.get('elapsed_seconds', '?')}s  "
                     f"{task.get('label', '')}")
    return "\n".join(lines)


def format_triage(response: dict, **kwargs) -> str:
    """What a target is, and what it needs."""
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return format_error(response)
    lines = [f"{result.get('path', '')}", f"  format: {result.get('format', 'unknown')}"]
    if result.get("size"):
        lines.append(f"  size: {result.get('size')} bytes")
    facts = result.get("facts") or {}
    for key, value in facts.items():
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(item) for item in value[:8])
        lines.append(f"  {key}: {value}")
    recommendations = result.get("recommendations") or []
    if recommendations:
        lines.append("")
        for item in recommendations:
            lines.append(f"  - {item}")
    return "\n".join(lines)


def format_capabilities(response: dict, **kwargs) -> str:
    """Show what an instance can do: versions, flags and limits, not a bare dict."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)

    lines = [
        f"GhydraMCP {result.get('plugin_version', '?')} "
        f"(API {result.get('api_version', '?')})",
        f"  Ghidra: {result.get('ghidra_version', 'unknown')}  "
        f"Java: {result.get('java_version', 'unknown')}",
        f"  port: {result.get('port', '?')}  "
        f"headless: {result.get('headless', False)}",
    ]
    features = result.get("features") or {}
    if features:
        on = sorted(name for name, enabled in features.items() if enabled)
        off = sorted(name for name, enabled in features.items() if not enabled)
        lines.append("  features on: " + (", ".join(on) or "none"))
        if off:
            lines.append("  features off: " + ", ".join(off))
    limits = result.get("limits") or {}
    if limits:
        lines.append("  limits: " + ", ".join(
            f"{name}={value}" for name, value in sorted(limits.items())))
    compatibility = result.get("compatibility") or {}
    if compatibility:
        state = "ok" if compatibility.get("compatible") else "MISMATCH"
        lines.append(
            f"  compatibility: {state} (compiled against "
            f"{compatibility.get('compiled_against', '?')}, "
            f"setFieldName returns {compatibility.get('set_field_name_return', '?')})")
        if not compatibility.get("compatible"):
            lines.append("  remedy: " + str(compatibility.get("remedy", "")))
    return "\n".join(lines)


def format_context_pack(response: dict, **kwargs) -> str:
    """The budgeted dossier: sections, citations, omissions."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    lines = [
        f"Context pack [{result.get('template', '?')}] — "
        f"{result.get('question', '')}",
        f"  program: {result.get('program') or '?'}  "
        f"budget: {result.get('budget_tokens', '?')} tokens, "
        f"used {result.get('used_tokens', '?')}",
    ]
    for section in result.get("sections") or []:
        lines.append("")
        lines.append(f"## {section.get('title')}")
        lines.append(str(section.get("body", "")))
        if section.get("citations"):
            lines.append("  (addresses: " + ", ".join(section["citations"]) + ")")
    citations = result.get("citations") or []
    if citations:
        lines.append("")
        lines.append("Citations: " + ", ".join(citations))
    omitted = result.get("omitted") or []
    if omitted:
        lines.append("Omitted:")
        for item in omitted:
            lines.append(f"  - {item.get('section')}: {item.get('reason')}")
    return "\n".join(lines)


def format_capabilities_summary(response: dict, **kwargs) -> str:
    """Show a ranked capability triage, with the evidence behind each lead."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    summary = result.get("summary") or {}
    findings = result.get("findings") or []
    lines = [
        f"Capability triage for {result.get('program') or 'the program'}: "
        f"{len(findings)} technique(s) matched",
        f"  scanned {summary.get('imports_scanned', 0)} imports, "
        f"{summary.get('strings_scanned', 0)} strings against "
        f"{summary.get('rules', 0)} rules",
        "  " + str(result.get("method", "")),
    ]
    if result.get("failures"):
        lines.append("  unavailable: " + ", ".join(result["failures"]))
    for finding in findings:
        lines.append(
            f"  [{finding.get('confidence', '?'):>6}] {finding.get('id')} "
            f"{finding.get('name')}  score={finding.get('score')}")
        lines.append(f"           {finding.get('tactic', '')}")
        for evidence in (finding.get("evidence") or [])[:3]:
            lines.append(
                f"           - {evidence.get('kind')} {evidence.get('name')} "
                f"@ {evidence.get('address') or '?'}")
    if not findings:
        lines.append("  No known technique patterns matched.")
    return "\n".join(lines)


def format_telemetry_summary(response: dict, **kwargs) -> str:
    """The local usage summary: totals, the busiest tools, the advice."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    if not result.get("calls"):
        return f"No telemetry in the last {result.get('days', '?')} day(s)."
    lines = [
        f"Local telemetry — {result.get('calls')} calls in the last "
        f"{result.get('days')} day(s)  ({result.get('path', '')})",
        f"  {'tool':<32} {'calls':>5} {'fail':>4} {'avg ms':>7} {'tokens':>8}",
    ]
    for row in result.get("tools") or []:
        lines.append(f"  {row['tool']:<32} {row['calls']:>5} "
                     f"{row['failed']:>4} {row.get('ms_avg', 0):>7} "
                     f"{row['tokens']:>8}")
    codes = result.get("error_codes") or {}
    if codes:
        lines.append("Error codes: " + ", ".join(
            f"{code}={count}" for code, count in sorted(codes.items())))
    recommendations = result.get("recommendations") or []
    if recommendations:
        lines.append("Recommendations:")
        for item in recommendations:
            lines.append(f"  - {item}")
    return "\n".join(lines)


def format_runbook_record(response: dict, **kwargs) -> str:
    """A recorded runbook: where it went and which steps failed."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    lines = [f"Runbook recorded: {result.get('path', '?')} "
             f"({result.get('steps', 0)} step(s))"]
    for entry in result.get("failed") or []:
        lines.append(f"  failed step {entry.get('step')}: "
                     f"{entry.get('endpoint')} ({entry.get('code') or 'failed'})")
    return "\n".join(lines)


def format_runbook_replay(response: dict, **kwargs) -> str:
    """A replayed runbook: what is identical, what moved, what failed."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    lines = [f"Replay: {result.get('total', 0)} step(s) - "
             f"{result.get('identical', 0)} identical, "
             f"{result.get('changed', 0)} changed, "
             f"{result.get('failed', 0)} failed"]
    if result.get("program_changed"):
        lines.append("  note: the program fingerprint changed since the recording")
    for item in result.get("steps") or []:
        marker = {"identical": "SAME", "changed": "DIFF", "failed": "FAIL"}.get(
            item.get("status"), "????")
        line = f"  [{marker}] step {item.get('step')} {item.get('endpoint')}"
        if item.get("code"):
            line += f" ({item['code']})"
        if item.get("reason"):
            line += f" - {item['reason']}"
        lines.append(line)
    return "\n".join(lines)


def format_analysis_diff(response: dict, **kwargs) -> str:
    """Two snapshots compared: functions, imports and strings."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    summary = result.get("summary") or {}
    functions = result.get("functions") or {}
    lines = ["Diff" + (" - the program fingerprint changed"
                       if result.get("program_changed")
                       else " - same program fingerprint")]
    if not functions.get("complete", True):
        lines.append("  note: a function listing was truncated; the counts are a floor")
    # A section that was not read to its end supports no removal claim, and the
    # reader has to know which ones those were.
    for section_name in ("imports", "strings"):
        if not (result.get(section_name) or {}).get("complete", True):
            lines.append(f"  note: the {section_name} listing was truncated; no "
                         f"removal is claimed from it")
    lines.append(f"  functions: +{summary.get('functions_added', 0)} "
                 f"-{summary.get('functions_removed', 0)} "
                 f"~{summary.get('functions_renamed', 0)} renamed "
                 f"({functions.get('count_a', 0)} -> {functions.get('count_b', 0)})")
    lines.append(f"  imports:   +{summary.get('imports_added', 0)} "
                 f"-{summary.get('imports_removed', 0)}")
    lines.append(f"  strings:   +{summary.get('strings_added', 0)} "
                 f"-{summary.get('strings_removed', 0)}")

    def section(title, rows, render):
        if not rows:
            return
        lines.append("")
        lines.append(f"{title}:")
        for row in rows[:40]:
            lines.append("  " + render(row))
        if len(rows) > 40:
            lines.append(f"  ... {len(rows) - 40} more")

    section("functions added", functions.get("added") or [],
            lambda row: f"+ {row.get('address')} {row.get('name') or '?'}")
    section("functions removed", functions.get("removed") or [],
            lambda row: f"- {row.get('address')} {row.get('name') or '?'}")
    section("functions renamed", functions.get("renamed") or [],
            lambda row: f"~ {row.get('address')} {row.get('from')} -> {row.get('to')}")
    section("imports added", (result.get("imports") or {}).get("added") or [],
            lambda row: f"+ {row}")
    section("imports removed", (result.get("imports") or {}).get("removed") or [],
            lambda row: f"- {row}")
    section("strings added", (result.get("strings") or {}).get("added") or [],
            lambda row: f"+ {str(row)[:100]}")
    section("strings removed", (result.get("strings") or {}).get("removed") or [],
            lambda row: f"- {str(row)[:100]}")
    # What was not seen, kept apart from what is known to be gone.
    for section_name in ("imports", "strings"):
        rows = (result.get(section_name) or {}).get("removed_not_seen") or []
        if rows:
            lines.append("")
            lines.append(f"{section_name} not seen in the second listing "
                         "(the listing was not read to its end):")
            for row in rows[:40]:
                lines.append(f"  ? {str(row)[:100]}")
    return "\n".join(lines)


def format_analysis_taint(response: dict, **kwargs) -> str:
    """Source-to-sink hypotheses: confidence, evidence and the disclaimer."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    source = result.get("source") or {}
    sink = result.get("sink") or {}
    counts = _taint_summarize(result)
    lines = [f"Taint hypotheses: {source.get('name', '?')} -> {sink.get('name', '?')}",
             f"  source sites: {source.get('sites', 0)}  "
             f"sink sites: {sink.get('sites', 0)}  "
             f"functions examined: {result.get('functions_examined', 0)}"]
    if not counts["found"]:
        lines.append("  no source-to-sink path was found - this is not proof of "
                     "safety (the search is linear and bounded)")
    for item in (result.get("hypotheses") or [])[:20]:
        lines.append(f"  [{item.get('confidence')}] {item.get('reason')}")
        if item.get("source_call"):
            lines.append(f"      source call at {item['source_call']}")
        if item.get("sink_call"):
            lines.append(f"      sink call at {item['sink_call']}")
        hops = item.get("hops") or []
        if hops:
            lines.append("      hops: " + " -> ".join(str(hop) for hop in hops))
    if result.get("disclaimer"):
        lines.append("")
        lines.append(result["disclaimer"])
    return "\n".join(lines)


def format_mission_start(response: dict, **kwargs) -> str:
    """A mission dossier: findings, verification and what was not determined."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    return str(result.get("dossier") or "")


def format_cache_stats(response: dict, **kwargs) -> str:
    """The cache: entries, bytes, programs, age."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)

    def when(value):
        if not isinstance(value, (int, float)):
            return "?"
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(value))

    return "\n".join([
        f"Decompile cache: {result.get('path', '?')}",
        f"  entries: {result.get('entries', 0)}  "
        f"bytes: {result.get('bytes', 0)} of {result.get('max_bytes', 0)}",
        f"  programs: {result.get('programs', 0)}  "
        f"kinds: {', '.join(result.get('kinds') or []) or '-'}",
        f"  oldest: {when(result.get('oldest'))}  "
        f"newest: {when(result.get('newest'))}",
    ])


def format_fleet_query(response: dict, **kwargs) -> str:
    """The fleet answer: one row per binary, and what could not be asked."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    kind = result.get("kind")
    target = result.get("target")
    lines = ["Fleet: " + str(kind) + (f" {target}" if target else ""),
             f"  binaries: {result.get('count', 0)}  "
             f"with it: {result.get('with_it', 0)}  "
             f"without it: {result.get('without_it', 0)}"]
    for row in result.get("binaries") or []:
        marker = "YES" if row.get("present") else ("no " if row.get("ok") else "???")
        line = (f"  [{marker}] {row.get('name') or row.get('identity')}"
                f"  ports {','.join(str(port) for port in row.get('ports') or [])}")
        detail = row.get("detail") or {}
        if detail.get("address"):
            line += f"  at {detail['address']}"
        if detail.get("count") is not None:
            line += f"  refs {detail['count']}"
        if detail.get("matched"):
            line += f"  matched {', '.join(str(m) for m in detail['matched'][:2])}"
        if row.get("complete") is False:
            line += "  (listing truncated)"
        lines.append(line)
        if row.get("disagreements"):
            lines.append(f"       the ports disagree: {row['disagreements']}")
    for item in result.get("unreachable") or []:
        lines.append(f"  [---] port {item.get('port')} did not answer "
                     f"({item.get('reason')})")
    if result.get("partial"):
        lines.append(f"  note: the question could not be answered for "
                     f"{len(result['partial'])} member(s)")
    return "\n".join(lines)


def format_bsim_status(response: dict, **kwargs) -> str:
    """Whether a signature query is possible, and what is missing if not."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    state = "ready" if result.get("ready") else "not ready"
    lines = [f"BSim: {state}",
             f"  engine: {'present' if result.get('available') else 'absent'}",
             f"  database: {result.get('database') or '(none configured)'}"]
    if result.get("database"):
        exists = result.get("database_exists")
        lines.append("  database exists: " + ("not checked" if exists is None else "yes" if exists else "no"))
    if result.get("reason"):
        lines.append(f"  {result['reason']}")
    return "\n".join(lines)


def format_bsim_ingest(response: dict, **kwargs) -> str:
    """What the ingest did: how much was scanned, how much BSim inserted."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    if result.get("already_present"):
        lines = [f"BSim ingest: {result.get('program')} is already in the database",
                 f"  database: {result.get('database')}",
                 f"  inserted: 0 functions (nothing to do)"]
        if result.get("reason"):
            lines.append(f"  {result['reason']}")
        return "\n".join(lines)
    lines = [f"BSim ingest: {result.get('program')}",
             f"  database: {result.get('database')}"
             + (" (created)" if result.get("created") else ""),
             f"  discovered: {result.get('discovered_functions', 0)} functions",
             f"  scanned: {result.get('scanned_functions', 0)}"
             f" ({result.get('skipped_functions', 0)} skipped)",
             f"  described: {result.get('described_functions', 0)}",
             f"  inserted: {result.get('inserted_functions', 0)} functions"
             f" into {result.get('inserted_executables', 0)} executable(s)",
             f"  took: {result.get('seconds', 0)}s"]
    if result.get("track_call_graph") is False:
        lines.append("  call graph: not recorded (track_call_graph=false)")
    if result.get("reason"):
        lines.append(f"  note: {result['reason']}")
    return "\n".join(lines)


def format_bsim_query(response: dict, **kwargs) -> str:
    """Which stored functions look like this one, with BSim's numbers."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    lines = [f"BSim query: {result.get('function')} at {result.get('address')}",
             f"  database: {result.get('database')}",
             f"  threshold: similarity >= {result.get('min_similarity')}",
             f"  matches: {result.get('returned', 0)}"
             f" (of {result.get('total_considered', 0)} considered)"]
    if result.get("filters"):
        lines.append("  filters (AND, exact metadata): "
                     + json.dumps(result["filters"], ensure_ascii=False, sort_keys=True))
    if "available_categories" in result:
        lines.append("  available categories: "
                     + json.dumps(result["available_categories"], ensure_ascii=False))
    for match in result.get("matches") or []:
        where = match.get("executable") or "?"
        path = match.get("path")
        lines.append(f"  {match.get('similarity')} similarity,"
                     f" significance {match.get('significance')}:"
                     f" {match.get('function')} @ {match.get('address')}"
                     f" in {where}" + (f" ({path})" if path else ""))
        lines.append(f"    match_id: {match.get('match_id')}"
                     + ("" if match.get("reference_available") else " (reference unavailable)"))
    if result.get("reason"):
        lines.append(f"  {result['reason']}")
    return "\n".join(lines)


def _format_bsim_multi(response: dict) -> str:
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    overview = result.get("mode") == "overview"
    lines = [f"BSim {result.get('mode')}: {result.get('program')}",
             f"  source program ID: {result.get('source_program_id')}",
             f"  source modification: {result.get('source_modification')}",
             f"  scope: {'address-ordered page; ranking is page-local, not global' if overview else 'explicit source entries only'}",
             f"  scanned: {result.get('scanned', 0)}; searched: {result.get('searched', 0)}",
             f"  thresholds: similarity >= {result.get('min_similarity')}, significance >= {result.get('min_significance')}",
             f"  candidate limit: {result.get('max_matches')} per source",
             "  filters (AND, exact metadata): "
             + json.dumps(result.get("filters", {}), ensure_ascii=False, sort_keys=True),
             "  available categories: "
             + json.dumps(result.get("available_categories", []), ensure_ascii=False)]
    for row in result.get("results", []):
        lines.append(f"  {row.get('source_address')} {row.get('function')}: {row.get('status')}")
        for match in row.get("matches", []):
            lines.append(f"    {match.get('similarity')} similarity, significance {match.get('significance')}: "
                         f"{match.get('function')} @ {match.get('address')} in {match.get('executable')}")
            lines.append(f"      match_id: {match.get('match_id')}"
                         + ("" if match.get("reference_available") else " (reference unavailable)"))
        if row.get("code") or row.get("reason"):
            lines.append(f"    {row.get('code') or ''}: {row.get('reason') or ''}")
        if row.get("complete") is not True:
            lines.append("    incomplete: skipped/failed search, missing signature or bounded candidates; not whole-corpus absence")
    lines.append("  complete: " + ("yes" if result.get("complete") is True else
                 "no — more pages, skipped/failed sources or bounded candidates remain"))
    if overview:
        lines.append(f"  page offset: {result.get('offset')}; max functions: {result.get('max_functions')}; "
                     f"next offset: {result.get('next_offset')}; has more: {result.get('has_more')}")
        if result.get("has_more"):
            lines.append(f"  Continue with offset={result.get('next_offset')}, "
                         f"expected_program={json.dumps(result.get('source_program_id'))}, "
                         f"expected_modification={result.get('source_modification')}; retain the same scope and limits.")
    if result.get("reason"):
        lines.append(f"  {result['reason']}")
    return "\n".join(lines)


def format_bsim_overview(response: dict, **kwargs) -> str:
    """Page-local ranking, candidate identities and stamped pagination."""
    return _format_bsim_multi(response)


def format_bsim_batch_query(response: dict, **kwargs) -> str:
    """Explicit-source results without hiding skipped, failed or bounded evidence."""
    return _format_bsim_multi(response)


def format_bsim_comparison(response: dict, **kwargs) -> str:
    """Show the selected match's code diff and non-mutating change preview."""
    if not response.get("success", False):
        return format_error(response)
    return _core_bsim_render_comparison(response.get("result", {}))


def format_bsim_prepare_apply(response: dict, **kwargs) -> str:
    """Show the complete native preview and token, never imply application."""
    if not response.get("success", False):
        return format_error(response)
    return ("No changes applied. Review preview, then call bsim_apply_match explicitly.\n"
            + json.dumps(response.get("result", {}), ensure_ascii=False, indent=2))


def format_bsim_apply_match(response: dict, **kwargs) -> str:
    """Retain the concrete native application outcome without truncation."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", {})
    heading = ("Applied prepared signature and types." if result.get("applied") is True
               else "No application confirmed.")
    return heading + "\n" + json.dumps(result, ensure_ascii=False, indent=2)


def format_bsim_apply_names(response: dict, **kwargs) -> str:
    """What apply-names did, or would do, with the match that justified it."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    if result.get("already_named"):
        return "\n".join([
            f"BSim apply: {result.get('from')} already carries the matched name",
            f"  database: {result.get('database')}"])
    match = result.get("match") or {}
    lines = [f"BSim apply: {result.get('from')} -> {result.get('to')}",
             f"  database: {result.get('database')}",
             f"  from: {match.get('executable') or '?'}"
             f" {match.get('function')} @ {match.get('address')}",
             f"  similarity: {match.get('similarity')}"
             f" (significance {match.get('significance')})",
             f"  floor: {result.get('min_similarity')}"]
    if result.get("applied"):
        lines.append("  applied: yes (undo in Ghidra if the match is wrong)")
    elif result.get("would_rename"):
        lines.append("  applied: no (dry run) — pass dry_run=False to rename")
    if result.get("reason") and not result.get("applied"):
        lines.append(f"  {result['reason']}")
    return "\n".join(lines)


def format_bsim_diff(response: dict, **kwargs) -> str:
    """What changed between two versions, paired by signature."""
    if not response.get("success", False):
        return format_error(response)
    result = response.get("result", response)
    if not isinstance(result, dict):
        return str(result)
    lines = [f"BSim diff: {result.get('program')} against"
             f" {result.get('other_executable')}",
             f"  database has {result.get('discovered_functions', 0)} functions"
             f" in this program; compared {result.get('compared_functions', 0)}"
             f" ({result.get('not_compared', 0)} not compared)",
             f"  same: {result.get('same', 0)}, moved: {result.get('moved', 0)},"
             f" not found: {result.get('not_found', 0)},"
             f" no signature: {result.get('no_signature', 0)}",
             f"  threshold: similarity >= {result.get('min_similarity')}"]
    for pair in result.get("pairs") or []:
        kind = pair.get("class")
        if kind in ("same", "moved"):
            other = pair.get("other") or {}
            lines.append(f"  [{kind}] {pair.get('function')} @"
                         f" {pair.get('address')} ->"
                         f" {other.get('function')} @ {other.get('address')}"
                         f" ({other.get('similarity')} similar)")
        else:
            lines.append(f"  [{kind}] {pair.get('function')} @"
                         f" {pair.get('address')}")
    for gap in result.get("query_failures") or []:
        lines.append(f"  [query failed] {gap.get('function')}:"
                     f" {gap.get('code')} — {gap.get('reason')}")
    if not result.get("pairs"):
        lines.append("  no function was compared")
    return "\n".join(lines)


def format_search(response: dict, **kwargs) -> str:
    """Format a program-wide search as plain text."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    hits = result.get("hits") or []
    counts = result.get("counts") or {}

    lines = [f"Search '{result.get('query', '')}': {result.get('count', len(hits))} hit(s)"]
    if counts:
        lines.append("  " + ", ".join(f"{kind}: {count}" for kind, count in counts.items()))
    lines.append("")

    for hit in hits:
        if not isinstance(hit, dict):
            lines.append(f"  {hit}")
            continue
        head = f"  [{hit.get('kind', '?')}] {hit.get('name') or hit.get('address') or ''}"
        if hit.get("address"):
            head += f" @ {hit['address']}"
        if hit.get("score") is not None:
            head += f" (score {hit['score']})"
        lines.append(head)
        snippet = str(hit.get("snippet") or "").strip()
        if snippet:
            lines.append(f"      {snippet}")

    if not hits:
        lines.append("  no hit")
    return "\n".join(lines)


def format_functions_patch(response: dict, **kwargs) -> str:
    """Format a patch as the bytes before and after."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    applied = bool(result.get("applied"))
    state = "applied" if applied else "preview only (nothing written)"
    return "\n".join([
        f"Patch at {result.get('address', '?')}: {state}",
        f"  assembly: {result.get('assembly', '')}",
        f"  before:   {result.get('beforeHex', '')}",
        f"  after:    {result.get('afterHex', '')}",
        f"  length:   {result.get('length', '')}",
    ])


def format_functions_snapshot(response: dict, **kwargs) -> str:
    """Format a stored decompilation snapshot."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    return "\n".join([
        f"Snapshot of {result.get('functionName', '?')} @ {result.get('functionAddress', '?')}",
        f"  hash: {result.get('hash', '')}",
        f"  timestamp: {result.get('timestamp', '')}",
        f"  lines: {result.get('lines', '')}",
    ])


def format_functions_diff(response: dict, **kwargs) -> str:
    """Format the diff between a stored snapshot and the current decompilation."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    lines = [
        f"Diff against the snapshot {result.get('previousHash', '')} "
        f"(taken {result.get('previousTimestamp', '')})",
        f"  +{result.get('added', 0)} added, -{result.get('removed', 0)} removed, "
        f"~{result.get('changed', 0)} changed",
        "",
    ]

    for entry in result.get("lines") or []:
        if not isinstance(entry, dict):
            continue
        kind = entry.get("type", "equal")
        text = entry.get("text", "")
        if kind == "add":
            lines.append(f"  + {text}")
        elif kind == "remove":
            lines.append(f"  - {text}")
        else:
            lines.append(f"    {text}")

    return "\n".join(lines)


def format_functions_job(response: dict, **kwargs) -> str:
    """Format the state of a background decompilation."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    lines = []
    if result.get("status"):
        lines.append(f"Job {result.get('jobId', '?')}: {result['status']}")
    else:
        lines.append(f"Job {result.get('jobId', '?')}")
    if result.get("cancelRequested"):
        lines.append("  cancel requested")
    if result.get("error"):
        lines.append(f"  error: {result['error']}")
    decompilation = result.get("result")
    if isinstance(decompilation, dict):
        lines.append(f"  decompilation: {decompilation.get('functionName', '')} "
                     f"@ {decompilation.get('functionAddress', '')}")
    return "\n".join(lines)


def format_functions_struct_suggestions(response: dict, **kwargs) -> str:
    """Format the struct layouts a function's memory accesses suggest."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    function = result.get("function") or {}
    suggestions = result.get("suggestions") or []
    lines = [f"Struct suggestions for {function.get('name', '?')} "
             f"@ {function.get('address', '?')}", ""]

    for suggestion in suggestions:
        if not isinstance(suggestion, dict):
            continue
        lines.append(f"  {suggestion.get('base', '?')} (size {suggestion.get('totalSize', '?')}, "
                     f"{suggestion.get('accesses', '?')} access(es))")
        for field in suggestion.get("fields") or []:
            if not isinstance(field, dict):
                continue
            lines.append(f"    +{field.get('offset', '?')} size {field.get('size', '?')} "
                         f"{field.get('typeHint', '')} "
                         f"({field.get('accesses', '?')} access(es))")

    if not suggestions:
        lines.append("  no suggestion")
    return "\n".join(lines)


def format_batch(response: dict, **kwargs) -> str:
    """Format the outcome of a batch of analysis edits."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    lines = [f"Batch: {result.get('applied', 0)} applied, {result.get('failed', 0)} failed"]
    if result.get("rolledBack"):
        lines.append("  rolled back")
    lines.append("")

    for entry in result.get("results") or []:
        if not isinstance(entry, dict):
            continue
        head = f"  [{entry.get('index', '?')}] {entry.get('op', '?')}"
        if entry.get("ok"):
            lines.append(f"{head}: ok")
        else:
            lines.append(f"{head}: failed - {entry.get('error', '')}")

    return "\n".join(lines)


def format_program_undo_state(response: dict, **kwargs) -> str:
    """Format the undo/redo state of the current program."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    lines = [
        f"canUndo: {result.get('canUndo', False)} ({result.get('undoName', '')})",
        f"canRedo: {result.get('canRedo', False)} ({result.get('redoName', '')})",
    ]

    undo_stack = result.get("undoStack") or []
    redo_stack = result.get("redoStack") or []
    if undo_stack:
        lines.append("  undo stack: " + " | ".join(str(name) for name in undo_stack))
    if redo_stack:
        lines.append("  redo stack: " + " | ".join(str(name) for name in redo_stack))

    return "\n".join(lines)


def format_program_undo(response: dict, **kwargs) -> str:
    """Format the transactions an undo reverted."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    undone = result.get("undone") or []
    return "\n".join([
        "undone: " + (", ".join(str(name) for name in undone) if undone else "nothing"),
        f"canUndo: {result.get('canUndo', False)}",
        f"canRedo: {result.get('canRedo', False)}",
    ])


def format_program_redo(response: dict, **kwargs) -> str:
    """Format the transactions a redo replayed."""
    if not response.get("success", False):
        return format_error(response)

    result = response.get("result", {})
    if not isinstance(result, dict):
        return str(result)

    redone = result.get("redone") or []
    return "\n".join([
        "redone: " + (", ".join(str(name) for name in redone) if redone else "nothing"),
        f"canUndo: {result.get('canUndo', False)}",
        f"canRedo: {result.get('canRedo', False)}",
    ])


FORMATTERS = {
    "functions_list": format_functions_list,
    "functions_get": format_function_info,
    "functions_get_containing": format_functions_list,
    "functions_get_next": format_functions_list,
    "functions_get_prev": format_functions_list,
    "functions_decompile": format_decompile,
    "functions_batch_decompile": format_batch_decompile,
    "functions_patch": format_functions_patch,
    "functions_snapshot": format_functions_snapshot,
    "functions_diff": format_functions_diff,
    "functions_job_start": format_functions_job,
    "functions_job_status": format_functions_job,
    "functions_job_cancel": format_functions_job,
    "functions_struct_suggestions": format_functions_struct_suggestions,
    "functions_analyze": format_function_analysis,
    "functions_disassemble": format_disassembly,
    "functions_get_variables": format_variables,
    "xrefs_list": format_xrefs,
    "xrefs_find_by_name": format_xrefs_by_name,
    "scalars_search": format_scalars,
    "data_list": format_data_list,
    "data_list_strings": format_strings,
    "memory_read": format_memory,
    "memory_disassemble": format_disassembly,
    "instances_list": format_instances,
    "instances_discover": format_instances,
    "instances_current": format_instance_info,
    "instances_capabilities": format_capabilities,
    "analysis_capabilities_summary": format_capabilities_summary,
    "analysis_context_pack": format_context_pack,
    "tasks_list": format_tasks_list,
    "tasks_get": format_task_view,
    "tasks_cancel": format_task_view,
    "tools_groups": format_tool_groups,
    "tools_search": format_tool_matches,
    "tools_load_group": format_tool_groups,
    "tools_unload_group": format_tool_groups,
    "telemetry_summary": format_telemetry_summary,
    "structs_list": format_structs_list,
    "structs_get": format_struct_info,
    "analysis_get_callgraph": format_callgraph,
    "analysis_get_dataflow": format_dataflow,
    "analysis_trace_call_path": format_call_path,
    "analysis_callers": format_callers,
    "analysis_callees": format_callees,
    "analysis_status": format_generic_dict,
    "ui_get_current_address": format_generic_dict,
    "ui_get_current_function": format_function_info,
    "comments_get": format_generic_dict,
    "projects_list": format_generic_list,
    "projects_get": format_generic_dict,
    "programs_list": format_generic_list,
    "programs_get": format_generic_dict,
    "programs_overview": format_overview,
    "search_query": format_search,
    "batch_run": format_batch,
    "program_undo_state": format_program_undo_state,
    "program_undo": format_program_undo,
    "program_redo": format_program_redo,
    "project_info": format_project_info,
    "project_list_files": format_project_files,
    "classes_list": format_classes_list,
    "symbols_list": format_symbols_list,
    "symbols_imports": format_imports_exports,
    "symbols_exports": format_imports_exports,
    "segments_list": format_segments_list,
    "namespaces_list": format_namespaces_list,
    "variables_list": format_variables_list,
    "datatypes_list": format_datatypes_list,
    "datatypes_search": format_datatypes_list,
    "functions_get_cfg": format_cfg,
    "functions_get_pcode": format_pcode,
    "raw_image_define": format_generic_dict,
    "raw_image_cleanup": format_generic_dict,
    "kuna_status": format_kuna_status,
    "kuna_summary": format_kuna_summary,
    "kuna_functions": format_kuna_functions,
    "kuna_decompile": format_kuna_decompile,
    "kuna_disassemble": format_kuna_disassemble,
    "kuna_read": format_kuna_read,
    "kuna_strings": format_kuna_strings,
    "kuna_crypto": format_kuna_crypto,
    "kuna_xrefs": format_kuna_xrefs,
    "kuna_unpack": format_kuna_unpack,
    "kuna_export_start": format_kuna_export_start,
    "kuna_export_status": format_kuna_export_status,
    "kuna_export_read": format_kuna_export_read,
    "x64dbg_status": format_x64dbg_status,
    "x64dbg_tools": format_x64dbg_tools,
    "x64dbg_call": format_x64dbg_call,
    "x64dbg_target": format_x64dbg_target,
    "x64dbg_breakpoint_at": format_x64dbg_breakpoint_at,
    "x64dbg_go_to": format_x64dbg_go_to,
    "ida_instances": format_ida_result,
    "ida_status": format_ida_result,
    "ida_survey": format_ida_result,
    "ida_functions": format_ida_result,
    "ida_decompile": format_ida_result,
    "ida_disasm": format_ida_result,
    "ida_xrefs": format_ida_result,
    "ida_strings": format_ida_result,
    "ida_correlate": format_ida_result,
    "ida_sync": format_ida_result,
    "ida_call": format_ida_result,
    "ida_export_start": format_ida_result,
    "ida_export_status": format_ida_result,
    "ida_export_read": format_ida_result,
    "frida_status": format_frida_result,
    "frida_processes": format_frida_result,
    "frida_modules": format_frida_result,
    "frida_capture": format_frida_result,
    "frida_captures": format_frida_result,
    "frida_compare": format_frida_result,
    "frida_correlate": format_frida_result,
    "frida_dump_memory": format_frida_result,
    "frida_script": format_frida_result,
    "emu_status": format_emu_result,
    "emu_run": format_emu_result,
    "emu_function": format_emu_result,
    "emu_trace_values": format_emu_result,
    "inspect_address": format_address_context,
    "inspect_target": format_triage,
    "headless_start": format_headless,
    "headless_stop": format_generic_dict,
    "headless_status": format_generic_dict,
    "doctor_check": format_doctor,
    "evidence_add": format_generic_dict,
    "evidence_list": format_evidence,
    "evidence_export": format_generic_dict,
    "session_open": format_generic_dict,
    "session_list": format_sessions,
    "session_close": format_generic_dict,
    # These 28 used to have no FORMATTERS entry and silently degraded to
    # format_simple_result(response, "Done"), which threw away the result the
    # server returned (notably the script catalogue and the captured output of
    # scripts_run). Every tool now has a formatter; test_surface_parity.py
    # asserts the invariant over the whole registered catalogue.
    "analysis_run": format_generic_dict,
    "comments_set": format_generic_dict,
    "data_create": format_generic_dict,
    "data_delete": format_generic_dict,
    "data_rename": format_generic_dict,
    "data_set_type": format_generic_dict,
    "datatypes_create_enum": format_generic_dict,
    "datatypes_create_struct": format_generic_dict,
    "datatypes_create_union": format_generic_dict,
    "functions_create": format_generic_dict,
    "functions_delete": format_generic_dict,
    "functions_rename": format_generic_dict,
    "functions_set_comment": format_generic_dict,
    "functions_set_signature": format_generic_dict,
    "functions_update_variable": format_generic_dict,
    "instances_register": format_generic_dict,
    "instances_unregister": format_generic_dict,
    "instances_use": format_generic_dict,
    "memory_write": format_generic_dict,
    "programs_delete": format_generic_dict,
    "programs_save": format_generic_dict,
    "project_open_file": format_generic_dict,
    "scripts_list": format_generic_list,
    "scripts_run": format_generic_dict,
    "structs_add_field": format_generic_dict,
    "structs_create": format_generic_dict,
    "structs_delete": format_generic_dict,
    "structs_update_field": format_generic_dict,
    "runbook_record": format_runbook_record,
    "runbook_replay": format_runbook_replay,
    "analysis_diff": format_analysis_diff,
    "analysis_taint": format_analysis_taint,
    "mission_start": format_mission_start,
    "cache_stats": format_cache_stats,
    "cache_clear": format_cache_stats,
    "fleet_query": format_fleet_query,
    "bsim_status": format_bsim_status,
    "bsim_ingest": format_bsim_ingest,
    "bsim_query": format_bsim_query,
    "bsim_overview": format_bsim_overview,
    "bsim_batch_query": format_bsim_batch_query,
    "bsim_compare_match": format_bsim_comparison,
    "bsim_prepare_apply": format_bsim_prepare_apply,
    "bsim_apply_match": format_bsim_apply_match,
    "bsim_apply_names": format_bsim_apply_names,
    "bsim_diff_versions": format_bsim_diff,
    "connections_list": format_generic_list,
    "repositories_status": format_generic_dict,
    "repositories_list_files": format_generic_dict,
    "repositories_open": format_generic_dict,
    "repositories_checkout": format_generic_dict,
    "repositories_checkin": format_generic_dict,
}


def text_output(func):
    """Decorator that converts dict responses to plain text using registered formatters"""
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        started = time.perf_counter()
        response = func(*args, **kwargs)
        text = _render_tool_output(response, func.__name__, kwargs)
        _telemetry_safely(func.__name__, started, response, text)
        return text

    wrapper.__annotations__['return'] = str
    return wrapper


def _render_tool_output(response, name: str, kwargs: dict):
    """The body text_output used to have, with the Next: line (I8)."""
    # If already a string, pass through
    if isinstance(response, str):
        return response

    # GHYDRA_MCP_OUTPUT=json: the raw envelope, for a machine that
    # parses it. The error envelope goes out the same way.
    if RAW_OUTPUT:
        try:
            return json.dumps(response, default=str)
        except (TypeError, ValueError):
            return str(response)

    # Check for error first
    if isinstance(response, dict) and not response.get("success", True):
        return format_error(response)

    # Look up formatter by function name
    formatter = FORMATTERS.get(name)
    if formatter:
        text = formatter(response, **kwargs)
    else:
        # Fallback: format_simple_result for mutation operations
        text = format_simple_result(response, "Done")

    # Actionable HATEOAS (I8): the envelope's links, translated into the
    # bridge calls that follow them. The hrefs carry real values, so the
    # suggestion is a call the agent can make as it reads. A link that
    # does not map to a registered tool is left out — a wrong suggestion
    # is worse than none.
    suggestions = _suggested_calls(response, port=kwargs.get("port"))
    if suggestions:
        text += "\nNext: " + " | ".join(suggestions)
    return text


_ADDRESSISH = re.compile(r"^(0x[0-9a-fA-F]+|[0-9a-fA-F]{4,})$")


def _suggested_calls(response: dict, limit: int = 4, *, port: int | None = None) -> list[str]:
    """Translate the envelope's _links into registered bridge calls.

    Two shapes reach here: the raw envelope (``_links`` = rel -> {href,
    method}) and the one ``simplify_response`` returns for the ordinary HTTP
    tools (``_links`` is dropped and the hrefs are kept flat under
    ``api_links``). Both are read, so the suggestion is emitted either way.
    """
    if not isinstance(response, dict):
        return []
    links = response.get("_links")
    if not isinstance(links, dict):
        flat = response.get("api_links")
        if isinstance(flat, dict):
            links = {rel: {"href": href} for rel, href in flat.items()}
    if not isinstance(links, dict):
        return []
    registered = set(getattr(mcp._tool_manager, "_tools", {}))
    suggestions = []
    for rel, link in links.items():
        if rel == "self" or not isinstance(link, dict):
            continue  # self is the call that just happened
        href = link.get("href")
        if not isinstance(href, str) or not href.startswith("/"):
            continue
        path, _, query = href.partition("?")
        segments = [seg for seg in path.strip("/").split("/") if seg]
        fixed = {"/connections": "connections_list", "/repositories": "repositories_status",
                 "/repositories/files": "repositories_list_files"}.get(path)
        if fixed in registered:
            tool, values = fixed, []
        elif len(segments) >= 2:
            candidates = (f"{segments[0]}_{segments[-1]}",
                          f"{segments[0]}_get_{segments[-1]}")
            tool = next((name for name in candidates if name in registered), None)
            values = segments[1:-1]
        elif len(segments) == 1:
            tool = f"{segments[0]}_list" if f"{segments[0]}_list" in registered else None
            values = []
        else:
            continue
        if tool is None:
            continue
        args = []
        if values:
            # The address is the part of the path that looks like one. A path
            # with a verb in the middle ("/functions/0x401000/decompile/diff")
            # has the address first, so the last value is not always it.
            address = next((value for value in values if _ADDRESSISH.match(value)), None)
            arg_name = "address" if address else "name"
            args.append(f'{arg_name}="{address or values[-1]}"')
        for pair in query.split("&"):
            key, sep, value = pair.partition("=")
            if sep and (key in ("offset", "limit") or
                        tool == "bsim_overview" and key in (
                            "max_functions", "max_matches", "expected_modification",
                            "min_similarity", "min_significance")):
                args.append(f"{key}={unquote_plus(value)}")
            elif sep and key == "profile" and (tool.startswith("bsim_") or tool.startswith("repositories_")):
                args.append(f"profile={json.dumps(unquote_plus(value))}")
            elif sep and key == "path" and tool == "repositories_list_files":
                args.append(f"path={json.dumps(unquote_plus(value))}")
            elif sep and tool == "bsim_overview" and key in (
                    "expected_program", "executable", "architecture", "compiler", "categories"):
                args.append(f"{key}={json.dumps(unquote_plus(value), ensure_ascii=False)}")
        if tool == "bsim_overview" and port is not None:
            args.append(f"port={port}")
        if tool.startswith("repositories_") and not any(arg.startswith("profile=") for arg in args):
            continue
        suggestions.append(f"{tool}({', '.join(args)})" if args else f"{tool}()")
        if len(suggestions) >= limit:
            break
    return suggestions


def simplify_response(response: dict) -> dict:
    """
    Simplify HATEOAS response data for easier AI agent consumption
    - Removes _links from result entries
    - Flattens nested structures when appropriate
    - Preserves important metadata
    - Converts structured data like disassembly to text for easier consumption
    """
    if not isinstance(response, dict):
        return response

    # Make a copy to avoid modifying the original
    result = response.copy()
    
    # Store API response metadata
    api_metadata = {}
    for key in ["id", "instance", "timestamp", "size", "offset", "limit"]:
        if key in result:
            api_metadata[key] = result.get(key)
    
    # Simplify the main result data if present
    if "result" in result:
        # Handle array results
        if isinstance(result["result"], list):
            simplified_items = []
            for item in result["result"]:
                if isinstance(item, dict):
                    # Store but remove HATEOAS links from individual items
                    item_copy = item.copy()
                    links = item_copy.pop("_links", None)
                    
                    # Optionally store direct href links as more accessible properties
                    # This helps AI agents navigate the API without understanding HATEOAS
                    if isinstance(links, dict):
                        for link_name, link_data in links.items():
                            if isinstance(link_data, dict) and "href" in link_data:
                                item_copy[f"{link_name}_url"] = link_data["href"]
                    
                    simplified_items.append(item_copy)
                else:
                    simplified_items.append(item)
            result["result"] = simplified_items
        
        # Handle object results
        elif isinstance(result["result"], dict):
            result_copy = result["result"].copy()
            
            # Store but remove links from result object
            links = result_copy.pop("_links", None)
            
            # Add direct href links for easier navigation
            if isinstance(links, dict):
                for link_name, link_data in links.items():
                    if isinstance(link_data, dict) and "href" in link_data:
                        result_copy[f"{link_name}_url"] = link_data["href"]
            
            # Special case for disassembly - convert to text for easier consumption
            if "instructions" in result_copy and isinstance(result_copy["instructions"], list):
                disasm_text = ""
                for instr in result_copy["instructions"]:
                    if isinstance(instr, dict):
                        addr = instr.get("address", "")
                        mnemonic = instr.get("mnemonic", "")
                        operands = instr.get("operands", "")
                        bytes_str = instr.get("bytes", "")
                        
                        # Format: address: bytes  mnemonic operands
                        disasm_text += f"{addr}: {bytes_str.ljust(10)}  {mnemonic} {operands}\n"
                
                # Add the text representation
                result_copy["disassembly_text"] = disasm_text
                # Remove the original structured instructions to simplify the response
                result_copy.pop("instructions", None)
            
            # Special case for decompiled code - make sure it's directly accessible
            if "decompilation" in result_copy:
                result_copy["decompiled_text"] = result_copy["decompilation"]
            elif "ccode" in result_copy:
                result_copy["decompiled_text"] = result_copy["ccode"]
            elif "decompiled" in result_copy:
                result_copy["decompiled_text"] = result_copy["decompiled"]
            
            result["result"] = result_copy
    
    # Store but remove HATEOAS links from the top level
    links = result.pop("_links", None)
    
    # Add direct href links in a more accessible format
    if isinstance(links, dict):
        api_links = {}
        for link_name, link_data in links.items():
            if isinstance(link_data, dict) and "href" in link_data:
                api_links[link_name] = link_data["href"]
        
        # Add simplified links
        if api_links:
            result["api_links"] = api_links
    
    # Restore API metadata
    for key, value in api_metadata.items():
        if key not in result:
            result[key] = value
    
    return result

def negotiate_capabilities(result: dict, url: str = "") -> tuple[dict | None, str | None]:
    """Normalise a /capabilities (or /plugin-version) result and check compatibility.

    The old check compared API_VERSION by exact equality and let a mismatch
    surface much later as "No active Ghidra instance". This returns the
    normalised capability info plus an error that names both versions, the
    runtime and what to do about it. A plugin that only has /plugin-version
    still works: the missing keys get honest defaults.

    Args:
        result: The ``result`` object of the plugin's HATEOAS envelope.
        url: Instance URL, used in the mismatch message.

    Returns:
        tuple: ``(info, None)`` when compatible, ``(None, error_message)`` when not.
    """
    info = {
        "plugin_version": result.get("plugin_version", ""),
        "api_version": result.get("api_version", 0),
        "ghidra_version": result.get("ghidra_version", "unknown"),
        "java_version": result.get("java_version", "unknown"),
        "headless": bool(result.get("headless", False)),
        "features": result.get("features") or {},
        "limits": result.get("limits") or {},
        "compatibility": result.get("compatibility") or {},
    }
    if info["api_version"] != REQUIRED_API_VERSION:
        return None, (
            f"API version mismatch at {url or 'the instance'}: plugin reports API "
            f"{info['api_version']}, but bridge {BRIDGE_VERSION} requires "
            f"{REQUIRED_API_VERSION} (plugin {info['plugin_version'] or 'unknown'}, "
            f"Ghidra {info['ghidra_version']}, Java {info['java_version']}). "
            "Install a GhydraMCP extension built for this bridge, or rebuild the "
            "bridge against this API version. Optional features are discovered "
            "through GET /capabilities; an older plugin simply lacks them."
        )
    return info, None


def register_instance(port: int, url: str | None = None) -> str:
    """Register a new Ghidra instance
    
    Args:
        port: Port number of the Ghidra instance
        url: Optional URL if different from default http://host:port
    
    Returns:
        str: Confirmation message or error
    """
    if url is None:
        url = f"http://{ghidra_host}:{port}"

    try:
        # Prefer /capabilities for negotiation. An older plugin answers 404
        # there, so fall back to /plugin-version: the endpoint is additive and
        # API_VERSION does not move.
        response = _http_session().get(f"{url}/capabilities", timeout=2)
        if response.status_code == 404:
            response = _http_session().get(f"{url}/plugin-version", timeout=2)
        
        if not response.ok:
            return f"Error: Instance at {url} is not responding properly to HATEOAS API"

        project_info = {"url": url}

        try:
            # Check plugin version to ensure compatibility
            try:
                version_data = response.json()
                if "result" in version_data:
                    result = version_data["result"]
                    if isinstance(result, dict):
                        plugin_version = result.get("plugin_version", "")
                        api_version = result.get("api_version", 0)
                        
                        project_info["plugin_version"] = plugin_version
                        project_info["api_version"] = api_version
                        
                        # Verify API version compatibility, with the versions and
                        # runtime in the message instead of a generic failure later.
                        negotiated, error_msg = negotiate_capabilities(result, url)
                        if error_msg:
                            print(error_msg, file=sys.stderr)
                            return error_msg
                        project_info["capabilities"] = negotiated
                        compat = negotiated.get("compatibility") or {}
                        if compat and not compat.get("compatible", True):
                            print("WARNING: incompatible Ghidra build: "
                                  + str(compat.get("remedy", "")), file=sys.stderr)

                        print(f"Connected to Ghidra plugin version {plugin_version} with API version {api_version}")
            except Exception as e:
                print(f"Error parsing plugin version: {e}", file=sys.stderr)
            
            # Get program info from HATEOAS API
            info_url = f"{url}/program"
            
            try:
                info_response = _http_session().get(info_url, timeout=2)
                if info_response.ok:
                    try:
                        info_data = info_response.json()
                        if "result" in info_data:
                            result = info_data["result"]
                            if isinstance(result, dict):
                                # Extract project and file from programId (format: "project:/file")
                                program_id = result.get("programId", "")
                                if ":" in program_id:
                                    project_name, file_path = program_id.split(":", 1)
                                    project_info["project"] = project_name
                                    # Remove leading slash from file path if present
                                    if file_path.startswith("/"):
                                        file_path = file_path[1:]
                                    project_info["path"] = file_path
                                
                                # Get file name directly from the result
                                project_info["file"] = result.get("name", "")
                                
                                # Get other metadata
                                project_info["language_id"] = result.get("languageId", "")
                                project_info["compiler_spec_id"] = result.get("compilerSpecId", "")
                                project_info["image_base"] = result.get("imageBase", result.get("image_base", ""))
                                project_info["headless"] = bool(result.get("headless", False))
                                
                                # Store _links from result for HATEOAS navigation
                                if "_links" in result:
                                    project_info["_links"] = result.get("_links", {})
                    except Exception as e:
                        print(f"Error parsing info endpoint: {e}", file=sys.stderr)
            except Exception as e:
                print(f"Error connecting to info endpoint: {e}", file=sys.stderr)
        except Exception:
            # Non-critical, continue with registration even if project info fails
            pass

        with instances_lock:
            active_instances[port] = project_info

        return f"Registered instance on port {port} at {url}"
    except Exception as e:
        return f"Error: Could not connect to instance at {url}: {str(e)}"

def _probe_instance(port, scan_host, timeout):
    """Probe one port for a GhidraMCP instance.

    Returns the plugin-version payload when the port answers with the HATEOAS
    envelope, or None when nothing is there.
    """
    url = f"http://{scan_host}:{port}"
    try:
        response = _http_session().get(f"{url}/plugin-version",
                                       headers={'Accept': 'application/json',
                                                'X-Request-ID': f"discovery-{int(time.time() * 1000)}"},
                                       timeout=timeout)
        if not response.ok:
            return None
        try:
            json_data = response.json()
        except ValueError:
            print(f"Port {port} returned non-HATEOAS response", file=sys.stderr)
            return None
        if not ("success" in json_data and json_data["success"] and "result" in json_data):
            return None
        return json_data
    except requests.exceptions.RequestException:
        return None


def _quick_scan(force: bool = False) -> None:
    """Scan the quick range, at most once per QUICK_SCAN_TTL.

    The scan is the only slow part of listing the instances, and a run of
    calls does not need a fresh scan each time: the background daemon keeps
    the registry up to date.
    """
    global _last_quick_scan
    with _scan_lock:
        now = time.monotonic()
        if not force and (now - _last_quick_scan) < QUICK_SCAN_TTL:
            return
        _last_quick_scan = now
        _discover_instances(QUICK_DISCOVERY_RANGE, host=None, timeout=DISCOVERY_PROBE_TIMEOUT)


def _discover_instances(port_range, host=None, timeout=0.5) -> dict:
    """Internal function to discover NEW Ghidra instances by scanning ports

    This function only returns newly discovered instances that weren't already
    in the active_instances registry. Use instances_discover() for a complete
    list including already known instances.
    """
    found_instances = []
    scan_host = host if host is not None else ghidra_host

    with instances_lock:
        known = set(active_instances)
    candidates = [port for port in port_range if port not in known]
    if not candidates:
        return {"found": 0, "instances": found_instances}

    # Probe the ports concurrently. The scan is I/O bound, and going one port
    # at a time meant every closed port cost a full round trip before the next
    # one was tried.
    with ThreadPoolExecutor(max_workers=min(16, len(candidates))) as pool:
        payloads = list(pool.map(lambda p: _probe_instance(p, scan_host, timeout), candidates))

    for port, json_data in zip(candidates, payloads):
        if json_data is None:
            continue
        url = f"http://{scan_host}:{port}"
        # Instead of relying only on register_instance, which already checks program info,
        # extract additional information here for more detailed discovery results
        result = register_instance(port, url)

        # Initialize report info
        instance_info = {
            "port": port,
            "url": url
        }

        # Extract version info for reporting
        if isinstance(json_data["result"], dict):
            instance_info["plugin_version"] = json_data["result"].get("plugin_version", "unknown")
            instance_info["api_version"] = json_data["result"].get("api_version", "unknown")
        else:
            instance_info["plugin_version"] = "unknown"
            instance_info["api_version"] = "unknown"

        # Include project details from registered instance in the report
        if port in active_instances:
            instance_info["project"] = active_instances[port].get("project", "")
            instance_info["file"] = active_instances[port].get("file", "")

        instance_info["result"] = result
        found_instances.append(instance_info)

    return {
        "found": len(found_instances),
        "instances": found_instances
    }

def periodic_discovery():
    """Periodically discover new instances"""
    while True:
        try:
            _discover_instances(FULL_DISCOVERY_RANGE, timeout=DISCOVERY_PROBE_TIMEOUT)

            # Snapshot the registry under the lock and do the HTTP checks
            # outside it. Holding instances_lock across the network calls made
            # every tool call queue behind the discovery round-trip, because
            # get_instance_url takes the same lock.
            with instances_lock:
                snapshot = list(active_instances.items())

            ports_to_remove = []
            for port, info in snapshot:
                url = info["url"]
                try:
                    # Check HATEOAS API via plugin-version endpoint
                    response = _http_session().get(f"{url}/plugin-version", timeout=1)
                    if not response.ok:
                        ports_to_remove.append(port)
                        continue

                    # Update program info if available (especially to get project name)
                    try:
                        info_url = f"{url}/program"
                        info_response = _http_session().get(info_url, timeout=1)
                        if info_response.ok:
                            try:
                                info_data = info_response.json()
                                if "result" in info_data:
                                    result = info_data["result"]
                                    if isinstance(result, dict):
                                        # Extract project and file from programId (format: "project:/file")
                                        program_id = result.get("programId", "")
                                        if ":" in program_id:
                                            project_name, file_path = program_id.split(":", 1)
                                            info["project"] = project_name
                                            # Remove leading slash from file path if present
                                            if file_path.startswith("/"):
                                                file_path = file_path[1:]
                                            info["path"] = file_path

                                        # Get file name directly from the result
                                        info["file"] = result.get("name", "")

                                        # Get other metadata
                                        info["language_id"] = result.get("languageId", "")
                                        info["compiler_spec_id"] = result.get("compilerSpecId", "")
                                        info["image_base"] = result.get("imageBase", result.get("image_base", ""))
                            except Exception as e:
                                print(f"Error parsing info endpoint during discovery: {e}", file=sys.stderr)
                    except Exception:
                        # Non-critical, continue even if update fails
                        pass

                except requests.exceptions.RequestException:
                    ports_to_remove.append(port)

            with instances_lock:
                for port in ports_to_remove:
                    if port in active_instances:
                        del active_instances[port]
                        print(f"Removed unreachable instance on port {port}")
        except Exception as e:
            print(f"Error in periodic discovery: {e}")

        time.sleep(10)

def handle_sigint(signum, frame):
    os._exit(0)

# ================= MCP Resources =================
# Resources provide information that can be loaded directly into context
# They focus on data and minimize metadata
#
# The URIs carry the ghidra:// scheme because a relative one is refused:
# the protocol types the URI of a read as a URL, and the server validates
# it before the resource is looked up. A resource whose URI no client can
# name is a resource nobody can read.

@mcp.resource(uri="ghidra://instance/{port}")
def ghidra_instance(port: int | None = None) -> dict:
    """Get detailed information about a Ghidra instance and the loaded program
    
    Args:
        port: Specific Ghidra instance port (optional, uses current if omitted)
        
    Returns:
        dict: Detailed information about the Ghidra instance and loaded program
    """
    port = _get_instance_port(port)
    response = safe_get(port, "program")
    
    if not isinstance(response, dict) or not response.get("success", False):
        return {"error": f"Unable to access Ghidra instance on port {port}"}
    
    # Extract only the most relevant information for the resource
    result = response.get("result", {})
    
    if not isinstance(result, dict):
        return {
            "success": False,
            "error": {
                "code": "INVALID_RESPONSE",
                "message": "Invalid response format from Ghidra instance"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    stats = result.get("statistics") or {}
    instance_info = {
        "port": port,
        "url": get_instance_url(port),
        "program_name": result.get("name", "unknown"),
        "program_id": result.get("programId", "unknown"),
        "language": result.get("languageId", "unknown"),
        "compiler": result.get("compilerSpecId", "unknown"),
        "base_address": result.get("imageBase", "0x0"),
        "function_count": stats.get("functionCount"),
        "symbol_count": stats.get("symbolCount")
    }
    
    # Add project information if available
    if "project" in active_instances[port]:
        instance_info["project"] = active_instances[port]["project"]
    
    return instance_info

@mcp.resource(uri="ghidra://instance/{port}/function/decompile/address/{address}")
def decompiled_function_by_address(port: int | None = None, address: str | None = None) -> str:
    """Get decompiled C code for a function by address
    
    Args:
        port: Specific Ghidra instance port
        address: Function address in hex format
        
    Returns:
        str: The decompiled C code as a string, or error message
    """
    if not address:
        return "Error: Address parameter is required"
    
    port = _get_instance_port(port)
    
    params = {
        "syntax_tree": "false",
        "style": "normalize"
    }
    
    endpoint = f"functions/{address}/decompile"
    
    response = safe_get(port, endpoint, params)
    simplified = simplify_response(response)
    
    # For a resource, we want to directly return just the decompiled code
    if (not isinstance(simplified, dict) or 
        not simplified.get("success", False) or 
        "result" not in simplified):
        error_message = "Error: Could not decompile function"
        if isinstance(simplified, dict) and "error" in simplified:
            if isinstance(simplified["error"], dict):
                error_message = simplified["error"].get("message", error_message)
            else:
                error_message = str(simplified["error"])
        return error_message
    
    # Extract just the decompiled code text
    result = simplified["result"]
    
    # Different endpoints may return the code in different fields, try all of them
    if isinstance(result, dict):
        for key in ["decompiled_text", "decompilation", "ccode", "decompiled"]:
            if key in result:
                return result[key]
    
    return "Error: Could not extract decompiled code from response"

@mcp.resource(uri="ghidra://instance/{port}/function/decompile/name/{name}")
def decompiled_function_by_name(port: int | None = None, name: str | None = None) -> str:
    """Get decompiled C code for a function by name
    
    Args:
        port: Specific Ghidra instance port
        name: Function name
        
    Returns:
        str: The decompiled C code as a string, or error message
    """
    if not name:
        return "Error: Name parameter is required"
    
    port = _get_instance_port(port)
    
    params = {
        "syntax_tree": "false",
        "style": "normalize"
    }
    
    endpoint = f"functions/by-name/{quote(name)}/decompile"
    
    response = safe_get(port, endpoint, params)
    simplified = simplify_response(response)
    
    # For a resource, we want to directly return just the decompiled code
    if (not isinstance(simplified, dict) or 
        not simplified.get("success", False) or 
        "result" not in simplified):
        error_message = "Error: Could not decompile function"
        if isinstance(simplified, dict) and "error" in simplified:
            if isinstance(simplified["error"], dict):
                error_message = simplified["error"].get("message", error_message)
            else:
                error_message = str(simplified["error"])
        return error_message
    
    # Extract just the decompiled code text
    result = simplified["result"]
    
    # Different endpoints may return the code in different fields, try all of them
    if isinstance(result, dict):
        for key in ["decompiled_text", "decompilation", "ccode", "decompiled"]:
            if key in result:
                return result[key]
    
    return "Error: Could not extract decompiled code from response"

@mcp.resource(uri="ghidra://instance/{port}/function/info/address/{address}")
def function_info_by_address(port: int | None = None, address: str | None = None) -> dict:
    """Get detailed information about a function by address
    
    Args:
        port: Specific Ghidra instance port
        address: Function address in hex format
        
    Returns:
        dict: Complete function information including signature, parameters, etc.
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    endpoint = f"functions/{address}"
    
    response = safe_get(port, endpoint)
    simplified = simplify_response(response)
    
    if (not isinstance(simplified, dict) or 
        not simplified.get("success", False) or 
        "result" not in simplified):
        return {
            "success": False,
            "error": {
                "code": "FUNCTION_NOT_FOUND",
                "message": "Could not get function information",
                "details": simplified.get("error") if isinstance(simplified, dict) else None
            },
            "timestamp": int(time.time() * 1000)
        }
    
    # Return just the function data without API metadata
    return simplified["result"]

@mcp.resource(uri="ghidra://instance/{port}/function/info/name/{name}")
def function_info_by_name(port: int | None = None, name: str | None = None) -> dict:
    """Get detailed information about a function by name
    
    Args:
        port: Specific Ghidra instance port
        name: Function name
        
    Returns:
        dict: Complete function information including signature, parameters, etc.
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    endpoint = f"functions/by-name/{quote(name)}"
    
    response = safe_get(port, endpoint)
    simplified = simplify_response(response)
    
    if (not isinstance(simplified, dict) or 
        not simplified.get("success", False) or 
        "result" not in simplified):
        return {
            "success": False,
            "error": {
                "code": "FUNCTION_NOT_FOUND",
                "message": "Could not get function information",
                "details": simplified.get("error") if isinstance(simplified, dict) else None
            },
            "timestamp": int(time.time() * 1000)
        }
    
    # Return just the function data without API metadata
    return simplified["result"]

def _disassembly_text(result) -> str:
    """Turn a disassembly result into text.

    The v3000 API hands the instruction list back as the result itself; the
    older API nested it under result["instructions"]. Both shapes are read
    here, so the resources do not answer "could not extract" for a response
    that plainly carries the listing.
    """
    if isinstance(result, list):
        instructions = result
    elif isinstance(result, dict):
        if isinstance(result.get("disassembly_text"), str):
            return result["disassembly_text"]
        instructions = result.get("instructions") or []
        if not instructions and isinstance(result.get("disassembly"), str):
            return result["disassembly"]
    else:
        instructions = []

    if not instructions:
        return "Error: Could not extract disassembly from response"

    lines = []
    for instr in instructions:
        if not isinstance(instr, dict):
            continue
        addr = instr.get("address", "")
        bytes_str = instr.get("bytes", "")
        mnemonic = instr.get("mnemonic", "")
        operands = instr.get("operands", "")
        # Format: address: bytes  mnemonic operands
        lines.append(f"{addr}: {bytes_str.ljust(10)}  {mnemonic} {operands}")

    return "\n".join(lines)


@mcp.resource(uri="ghidra://instance/{port}/function/disassembly/address/{address}")
def disassembly_by_address(port: int | None = None, address: str | None = None) -> str:
    """Get disassembled instructions for a function by address
    
    Args:
        port: Specific Ghidra instance port
        address: Function address in hex format
        
    Returns:
        str: Formatted disassembly listing as a string
    """
    if not address:
        return "Error: Address parameter is required"
    
    port = _get_instance_port(port)
    
    endpoint = f"functions/{address}/disassembly"
    
    response = safe_get(port, endpoint)
    simplified = simplify_response(response)
    
    if (not isinstance(simplified, dict) or 
        not simplified.get("success", False) or 
        "result" not in simplified):
        error_message = "Error: Could not get disassembly"
        if isinstance(simplified, dict) and "error" in simplified:
            if isinstance(simplified["error"], dict):
                error_message = simplified["error"].get("message", error_message)
            else:
                error_message = str(simplified["error"])
        return error_message
    
    # For a resource, we want to directly return just the disassembly text
    result = simplified["result"]

    return _disassembly_text(result)


@mcp.resource(uri="ghidra://instance/{port}/function/disassembly/name/{name}")
def disassembly_by_name(port: int | None = None, name: str | None = None) -> str:
    """Get disassembled instructions for a function by name
    
    Args:
        port: Specific Ghidra instance port
        name: Function name
        
    Returns:
        str: Formatted disassembly listing as a string
    """
    if not name:
        return "Error: Name parameter is required"
    
    port = _get_instance_port(port)
    
    endpoint = f"functions/by-name/{quote(name)}/disassembly"
    
    response = safe_get(port, endpoint)
    simplified = simplify_response(response)
    
    if (not isinstance(simplified, dict) or 
        not simplified.get("success", False) or 
        "result" not in simplified):
        error_message = "Error: Could not get disassembly"
        if isinstance(simplified, dict) and "error" in simplified:
            if isinstance(simplified["error"], dict):
                error_message = simplified["error"].get("message", error_message)
            else:
                error_message = str(simplified["error"])
        return error_message
    
    # For a resource, we want to directly return just the disassembly text
    result = simplified["result"]

    return _disassembly_text(result)

# ================= MCP Prompts =================
# Prompts define reusable templates for LLM interactions

@mcp.prompt("analyze_function")
def analyze_function_prompt(name: str | None = None, address: str | None = None, port: int | None = None):
    """A prompt to guide the LLM through analyzing a function
    
    Args:
        name: Function fully-qualified name (e.g. "FOM::Read"; a bare name matches the global namespace only), mutually exclusive with address
        address: Function address in hex format (mutually exclusive with address)
        port: Specific Ghidra instance port (optional)
    """
    port = _get_instance_port(port)
    
    # Get function name if only address is provided
    if address and not name:
        fn_info = function_info_by_address(address=address, port=port)
        if isinstance(fn_info, dict) and "name" in fn_info:
            name = fn_info["name"]
    
    # Create the template that guides analysis
    decompiled = ""
    disasm = ""
    fn_info = None
    
    if address:
        decompiled = decompiled_function_by_address(address=address, port=port)
        disasm = disassembly_by_address(address=address, port=port)
        fn_info = function_info_by_address(address=address, port=port)
    elif name:
        decompiled = decompiled_function_by_name(name=name, port=port)
        disasm = disassembly_by_name(name=name, port=port)
        fn_info = function_info_by_name(name=name, port=port)
    
    return {
        "prompt": f"""
        Analyze the following function: {name or address}
        
        Decompiled code:
        ```c
        {decompiled}
        ```
        
        Disassembly:
        ```
        {disasm}
        ```
        
        1. What is the purpose of this function?
        2. What are the key parameters and their uses?
        3. What are the return values and their meanings?
        4. Are there any security concerns in this implementation?
        5. Describe the algorithm or process being implemented.
        """,
        "context": {
            "function_info": fn_info
        }
    }

@mcp.prompt("identify_vulnerabilities")
def identify_vulnerabilities_prompt(name: str | None = None, address: str | None = None, port: int | None = None):
    """A prompt to help identify potential vulnerabilities in a function
    
    Args:
        name: Function fully-qualified name (e.g. "FOM::Read"; a bare name matches the global namespace only), mutually exclusive with address
        address: Function address in hex format (mutually exclusive with address)
        port: Specific Ghidra instance port (optional)
    """
    port = _get_instance_port(port)
    
    # Get function name if only address is provided
    if address and not name:
        fn_info = function_info_by_address(address=address, port=port)
        if isinstance(fn_info, dict) and "name" in fn_info:
            name = fn_info["name"]
    
    # Create the template focused on security analysis
    decompiled = ""
    disasm = ""
    fn_info = None
    
    if address:
        decompiled = decompiled_function_by_address(address=address, port=port)
        disasm = disassembly_by_address(address=address, port=port)
        fn_info = function_info_by_address(address=address, port=port)
    elif name:
        decompiled = decompiled_function_by_name(name=name, port=port)
        disasm = disassembly_by_name(name=name, port=port)
        fn_info = function_info_by_name(name=name, port=port)
    
    return {
        "prompt": f"""
        Analyze the following function for security vulnerabilities: {name or address}
        
        Decompiled code:
        ```c
        {decompiled}
        ```
        
        Look for these vulnerability types:
        1. Buffer overflows or underflows
        2. Integer overflow/underflow
        3. Use-after-free or double-free bugs
        4. Format string vulnerabilities
        5. Missing bounds checks
        6. Insecure memory operations
        7. Race conditions or timing issues
        8. Input validation problems
        
        For each potential vulnerability:
        - Describe the vulnerability and where it occurs
        - Explain the security impact
        - Suggest how it could be exploited
        - Recommend a fix
        """,
        "context": {
            "function_info": fn_info,
            "disassembly": disasm
        }
    }

@mcp.prompt("reverse_engineer_binary")
def reverse_engineer_binary_prompt(port: int | None = None):
    """A comprehensive prompt to guide the process of reverse engineering an entire binary
    
    Args:
        port: Specific Ghidra instance port (optional)
    """
    port = _get_instance_port(port)
    
    # Get program info for context
    program_info = ghidra_instance(port=port)
    
    # Create a comprehensive reverse engineering guide
    return {
        "prompt": f"""
        # Comprehensive Binary Reverse Engineering Plan
        
        Begin reverse engineering the binary {program_info.get('program_name', 'unknown')} using a methodical approach.
        
        ## Phase 1: Initial Reconnaissance
        1. Analyze entry points and the main function
        2. Identify and catalog key functions and libraries
        3. Map the overall program structure
        4. Identify important data structures
        
        ## Phase 2: Functional Analysis
        1. Start with main() or entry point functions and trace the control flow
        2. Find and rename all unnamed functions (FUN_*) called from main
        3. For each function:
           - Decompile and analyze its purpose
           - Rename with descriptive names following consistent patterns
           - Add comments for complex logic
           - Identify parameters and return values
        4. Follow cross-references (xrefs) to understand context of function usage
        5. Pay special attention to:
           - File I/O operations
           - Network communication
           - Memory allocation/deallocation
           - Authentication/encryption routines
           - Data processing algorithms
        
        ## Phase 3: Data Flow Mapping
        1. Identify key data structures and rename them meaningfully
        2. Track global variables and their usage across functions
        3. Map data transformations through the program
        4. Identify sensitive data handling (keys, credentials, etc.)
        
        ## Phase 4: Deep Analysis
        1. For complex functions, perform deeper analysis using:
           - Data flow analysis
           - Call graph analysis
           - Security vulnerability scanning
        2. Look for interesting patterns:
           - Command processing routines
           - State machines
           - Protocol implementations
           - Cryptographic operations
        
        ## Implementation Strategy
        1. Start with functions called from main
        2. Search for unnamed functions with pattern "FUN_*"
        3. Decompile each function and analyze its purpose
        4. Look at its call graph and cross-references to understand context
        5. Rename the function based on its behavior
        6. Document key insights
        7. Continue iteratively until the entire program flow is mapped
        
        ## Function Prioritization
        1. Start with entry points and initialization functions
        2. Focus on functions with high centrality in the call graph
        3. Pay special attention to functions with:
           - Command processing logic
           - Error handling
           - Security checks
           - Data transformation
        
        Remember to use the available GhydraMCP tools:
        - Use functions_list to find functions matching patterns
        - Use xrefs_list to find cross-references
        - Use functions_decompile for C-like representations
        - Use functions_disassemble for lower-level analysis
        - Use functions_rename to apply meaningful names
        - Use data_* tools to work with program data
        """,
        "context": {
            "program_info": program_info 
        }
    }

# ================= MCP Tools =================
# Since we can't use tool groups, we'll use namespaces in the function names

# Instance management tools
@mcp.tool()
@text_output
def instances_list() -> dict:
    """List all known Ghidra instances with automatic discovery

    This is the PRIMARY tool for discovering instances. It automatically scans
    for new instances on the default host (ports 8192-8201) before returning the list.

    IMPORTANT: This performs discovery automatically. You do NOT need to call
    instances_discover() separately unless scanning a different host.

    Returns:
        dict: Contains 'instances' list with all available Ghidra instances,
              each showing port, url, project, and file
    """
    # Auto-discover new instances before listing
    _quick_scan()

    with instances_lock:
        return {
            "instances": [
                {
                    "port": port,
                    "url": info["url"],
                    "project": info.get("project", ""),
                    "file": info.get("file", ""),
                    "headless": bool(info.get("headless", False))
                }
                for port, info in active_instances.items()
            ]
        }

@mcp.tool()
@text_output
def instances_discover(host: str | None = None) -> dict:
    """Scan a specific host for Ghidra instances (RARELY NEEDED)

    Use this ONLY when scanning a different host than the default.

    For normal usage, use instances_list() instead - it performs discovery
    automatically on the default host.

    Args:
        host: Hostname or IP to scan (default: localhost/configured ghidra_host)

    Returns:
        dict: Contains 'instances' list with all available instances after discovery
    """
    # Discover instances on the specified host
    if host is None or host == ghidra_host:
        _quick_scan(force=True)
    else:
        _discover_instances(QUICK_DISCOVERY_RANGE, host=host, timeout=DISCOVERY_PROBE_TIMEOUT)

    # Return all instances (same format as instances_list for consistency)
    with instances_lock:
        return {
            "instances": [
                {
                    "port": port,
                    "url": info["url"],
                    "project": info.get("project", ""),
                    "file": info.get("file", ""),
                    "headless": bool(info.get("headless", False))
                }
                for port, info in active_instances.items()
            ]
        }

@mcp.tool()
@text_output
def instances_register(port: int, url: str | None = None) -> dict:
    """Register a new Ghidra instance

    Args:
        port: Port number of the Ghidra instance
        url: Optional URL if different from default http://host:port

    Returns:
        dict: The envelope every tool answers in, with the confirmation in
              ``result.message``
    """
    # The envelope, not a bare sentence: `text_output` passes a string through
    # untouched, so a string answer never reaches the formatter the catalogue
    # says formats this tool.
    return {
        "success": True,
        "result": {"message": register_instance(port, url)},
        "timestamp": int(time.time() * 1000),
    }

@mcp.tool()
@text_output
def instances_unregister(port: int) -> dict:
    """Unregister a Ghidra instance

    Args:
        port: Port number of the instance to unregister

    Returns:
        dict: The envelope every tool answers in, with the confirmation in
              ``result.message``
    """
    with instances_lock:
        if port in active_instances:
            del active_instances[port]
            message = f"Unregistered instance on port {port}"
        else:
            message = f"No instance found on port {port}"
    return {
        "success": True,
        "result": {"message": message},
        "timestamp": int(time.time() * 1000),
    }

@mcp.tool()
@text_output
def instances_use(port: int) -> dict:
    """Set the current working Ghidra instance

    Args:
        port: Port number of the instance to use

    Returns:
        dict: The envelope every tool answers in, with the confirmation in
              ``result.message``
    """
    global current_instance_port

    # First validate that the instance exists and is active
    if port not in active_instances:
        # Try to register it if not found
        register_instance(port)
        if port not in active_instances:
            return {
                "success": False,
                "error": {
                    "code": "INSTANCE_NOT_FOUND",
                    "message": f"no active Ghidra instance found on port {port}",
                },
                "timestamp": int(time.time() * 1000),
            }

    # Set as current instance
    current_instance_port = port

    # Return information about the selected instance
    with instances_lock:
        info = active_instances[port]
        program = info.get("file", "unknown program")
        project = info.get("project", "unknown project")
        message = (f"Now using Ghidra instance on port {port} with {program} "
                   f"in project {project}")
    return {
        "success": True,
        "result": {"message": message},
        "timestamp": int(time.time() * 1000),
    }

@mcp.tool()
@text_output
def instances_current() -> dict:
    """Get information about the current working instance set by instances_use()

    Shows which Ghidra instance will be used when port is omitted from other tools.
    The default current instance is port 8192.

    Returns:
        dict: Details about the current instance including port, program, and project
    """
    return ghidra_instance(port=current_instance_port)


@mcp.tool()
@text_output
def instances_capabilities(port: int | None = None) -> dict:
    """Describe what a Ghidra instance can do, for capability negotiation.

    Returns the plugin, API, Ghidra and Java versions, whether the instance is
    headless, which feature flags are actually enabled, and the limits a client
    must respect. Older plugins that only have /plugin-version are answered
    with the subset that endpoint provides.

    Args:
        port: Specific Ghidra instance port (optional). Defaults to the current instance.

    Returns:
        dict: Capability payload with plugin_version, api_version, ghidra_version,
              java_version, headless, features and limits.
    """
    port = _get_instance_port(port)
    response = safe_get(port, "capabilities")
    if not response.get("success", False):
        # Additive endpoint: an older plugin has no /capabilities route.
        legacy = simplify_response(safe_get(port, "plugin-version"))
        if legacy.get("success", False):
            return legacy
    return simplify_response(response)

# Function tools
@mcp.tool()
@text_output
def functions_list(offset: int = 0, limit: int = 100,
                  name_contains: str | None = None,
                  name_matches_regex: str | None = None,
                  addr_min: str | None = None,
                  addr_max: str | None = None,
                  count: bool = True,
                  port: int | None = None) -> dict:
    """List functions with filtering and pagination

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        name_contains: Substring name filter (case-insensitive)
        name_matches_regex: Regex name filter
        addr_min: Only return functions at or above this address (hex)
        addr_max: Only return functions at or below this address (hex)
        count: Compute the total (default True); false skips the counting scan (I10)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of functions with pagination information
    """
    port = _get_instance_port(port)

    params = {
        "offset": offset,
        "limit": limit,
        "count": "true" if count else "false",
    }
    if name_contains:
        params["name_contains"] = name_contains
    if name_matches_regex:
        params["name_matches_regex"] = name_matches_regex
    if addr_min:
        params["addr_min"] = addr_min
    if addr_max:
        params["addr_max"] = addr_max

    response = safe_get(port, "functions", params)
    simplified = simplify_response(response)

    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)

    return simplified

@mcp.tool()
@text_output
def functions_get(name: str | None = None, address: str | None = None, port: int | None = None) -> dict:
    """Get detailed information about a function
    
    Args:
        name: Function fully-qualified name (e.g. "FOM::Read"; a bare name matches the global namespace only), mutually exclusive with address
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Detailed function information
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    if address:
        endpoint = f"functions/{address}"
    else:
        endpoint = f"functions/by-name/{quote(name)}"
    
    response = safe_get(port, endpoint)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_get_containing(address: str, port: int | None = None) -> dict:
    """Find the function containing the specified address

    Args:
        address: Memory address in hex format
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: List containing the function information if found
    """
    port = _get_instance_port(port)
    
    params = {
        "containing_addr": address
    }
    
    response = safe_get(port, "functions", params)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_get_next(address: str, port: int | None = None) -> dict:
    """Get the next function after the given address (by memory order)

    Args:
        address: Reference address in hex format
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Function immediately after the given address, or empty result if none
    """
    port = _get_instance_port(port)
    response = safe_get(port, "functions", {"after": address})
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_get_prev(address: str, port: int | None = None) -> dict:
    """Get the previous function before the given address (by memory order)

    Args:
        address: Reference address in hex format
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Function immediately before the given address, or empty result if none
    """
    port = _get_instance_port(port)
    response = safe_get(port, "functions", {"before": address})
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_decompile(name: str | None = None, address: str | None = None,
                        syntax_tree: bool = False, style: str = "normalize",
                        with_addresses: bool = False,
                        show_constants: bool = True, timeout: int = DEFAULT_DECOMPILATION_TIMEOUT,
                        start_line: int | None = None, end_line: int | None = None, max_lines: int | None = None,
                        use_cache: bool = False, max_age: int = 86400,
                        port: int | None = None) -> dict:
    """Get decompiled code for a function with optional line filtering and configurable options

    Args:
        name: Function fully-qualified name (e.g. "FOM::Read"; a bare name matches the global namespace only), mutually exclusive with address
        address: Function address in hex format (mutually exclusive with name)
        syntax_tree: Include syntax tree (default: False)
        style: Decompiler style (default: "normalize")
        with_addresses: Include the map from a decompiled line to the address
            behind it (default: False)
        show_constants: Show actual constant values (strings, numbers) instead of placeholder addresses (default: True)
        timeout: Decompilation timeout in seconds (default: GHIDRA_DECOMP_TIMEOUT or auto default)
        start_line: Start at this line number (1-indexed, optional)
        end_line: End at this line number (inclusive, optional)
        max_lines: Maximum number of lines to return (optional, takes precedence over end_line)
        use_cache: Serve an unchanged program from the local cache (default False)
        max_age: How old a cached answer may be, in seconds (default 86400)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Contains function information and decompiled code (potentially filtered).
              If filtering is applied, includes a 'filter' object with total_lines and applied parameters.

    Examples:
        # Get first 20 lines of decompiled code
        functions_decompile(name="main", max_lines=20)

        # Get lines 10-30
        functions_decompile(name="main", start_line=10, end_line=30)

        # Get 15 lines starting from line 25
        functions_decompile(name="main", start_line=25, max_lines=15)
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = {
        "syntax_tree": str(syntax_tree).lower(),
        "style": style,
        "show_constants": str(show_constants).lower(),
        "timeout": str(timeout)
    }

    # Add line filtering parameters if provided
    if start_line is not None:
        params["start_line"] = str(start_line)
    if end_line is not None:
        params["end_line"] = str(end_line)
    if max_lines is not None:
        params["max_lines"] = str(max_lines)

    # The address map travels only when it is asked for: the request of a
    # caller that does not want it stays the request it was before.
    if with_addresses:
        params["with_addresses"] = "true"

    if address:
        endpoint = f"functions/{address}/decompile"
    else:
        endpoint = f"functions/by-name/{quote(name)}/decompile"

    if use_cache:
        response, _cached = _cache_get_or_compute(
            port, "decompile", {"endpoint": endpoint, "params": params},
            lambda: safe_get(port, endpoint, params), max_age=max_age)
    else:
        response = safe_get(port, endpoint, params)
    simplified = simplify_response(response)

    return simplified


def _targets_text(value: Any) -> Any:
    """Take a list of targets as one piece of text.

    A client that hands over a nested list flattens it, and every value of
    the list arrives as a string. The text is the form nothing gets in the
    way of, so the schema asks for it; a list is still accepted, for the
    clients that deliver one.
    """
    if isinstance(value, (list, tuple, dict)):
        return json.dumps(value)
    return value


# The targets of a batch, as JSON text. The schema says string on purpose.
TargetsText = Annotated[str, BeforeValidator(_targets_text)]


def _parse_targets(text: str) -> list[str]:
    """The targets of a batch, from JSON text, from a bare name, or from a list.

    Args:
        text: JSON text ('["main", "0x401000"]'), a single name, several names
              separated by commas or newlines, or the list itself.

    Returns:
        list[str]: The targets, in order, without the empty ones.

    Raises:
        ValueError: when the text is JSON that is not a list of names.
    """
    if isinstance(text, (list, tuple)):
        return [str(item).strip() for item in text if str(item).strip()]

    raw = str(text).strip()
    if not raw:
        return []

    try:
        parsed = json.loads(raw)
    except ValueError:
        # Not JSON: a single name, or several separated by commas or newlines.
        return [part.strip() for part in re.split(r"[,\n]", raw) if part.strip()]

    if isinstance(parsed, list):
        return [str(item).strip() for item in parsed if str(item).strip()]
    if isinstance(parsed, str):
        return [parsed.strip()] if parsed.strip() else []
    raise ValueError("the targets must be a list of function names or addresses")


@mcp.tool()
@text_output
def functions_batch_decompile(targets: TargetsText,
                              timeout: int = DEFAULT_DECOMPILATION_TIMEOUT,
                              async_mode: bool = False,
                              port: int | None = None) -> dict:
    """Decompile a list of functions in one call

    Args:
        targets: The functions to decompile, as JSON text (e.g. '["main","0x401000"]').
                 A bare name or a comma-separated list is accepted too. Each target
                 is a function name or an address.
        timeout: Decompilation timeout per function, in seconds (default: 60)
        async_mode: Return a task handle immediately instead of blocking for the
                    whole batch (which the server runs one target at a time and
                    can take timeout x targets). Poll tasks_get(task_id).
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: One entry per target, with the decompiled code or the reason it
              failed. A target that resolves to nothing does not stop the batch.
              With async_mode=True: a task handle for tasks_get/tasks_cancel.
    """
    port = _get_instance_port(port)

    try:
        wanted = _parse_targets(targets)
    except ValueError as e:
        return {
            "success": False,
            "error": {
                "code": "INVALID_TARGETS",
                "message": str(e)
            },
            "timestamp": int(time.time() * 1000)
        }

    if not wanted:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "The targets parameter is required — a list of function names or addresses"
            },
            "timestamp": int(time.time() * 1000)
        }

    payload = {"targets": wanted, "timeout": timeout}
    if async_mode:
        return _task_spawn(
            "batch_decompile",
            f"{len(wanted)} target(s) on port {port}",
            body=lambda: safe_post(port, "functions/decompile-batch", payload),
            result_of=simplify_response)

    response = safe_post(port, "functions/decompile-batch", payload)
    return simplify_response(response)


# ================= Recompile and review =================
# The tools a recompile pass needs: assemble a replacement instruction and see
# the bytes before they are written, keep a snapshot of a decompilation, diff
# the next one against it, and run a long decompilation in the background.


def _decompile_option_params(style: str, syntax_tree: bool, with_addresses: bool,
                             timeout: int) -> dict:
    """The query the decompiler options travel in.

    The server reads ``?style=``, ``?syntax_tree=`` and ``?with_addresses=``,
    and it takes a boolean as the word it understands ("true"/"false").
    """
    return {
        "timeout": str(timeout),
        "style": style,
        "syntax_tree": str(syntax_tree).lower(),
        "with_addresses": str(with_addresses).lower(),
    }


@mcp.tool()
@text_output
def functions_patch(address: str, assembly: str, apply: bool = False,
                    port: int | None = None) -> dict:
    """Assemble replacement code at an address

    The default is a preview: the text is assembled and the bytes before and
    after are answered, but the program is not touched. Applying writes those
    bytes in one transaction and re-creates the instructions.

    Args:
        address: The address to patch (hex format)
        assembly: The instruction(s) to assemble, e.g. "mov eax, 1"
        apply: Write the bytes into the program (default: False, a preview only)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The address, the bytes before and after, and whether they were applied
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not assembly:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Assembly parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    # The server reads an absent dryRun as a dry run, so the flag always
    # travels: the preview is the default and writing is the explicit opt-in.
    payload = {"assembly": assembly, "dryRun": not apply}
    response = safe_post(port, f"functions/{address}/patch", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_snapshot(address: str, timeout: int = DEFAULT_DECOMPILATION_TIMEOUT,
                       style: str = "normalize", syntax_tree: bool = False,
                       with_addresses: bool = False, port: int | None = None) -> dict:
    """Store the current decompilation of a function as a snapshot

    The snapshot keeps the text and its hash, so a later diff can say what
    changed without comparing the text itself.

    Args:
        address: The function address (hex format)
        timeout: Decompilation timeout in seconds (default: GHIDRA_DECOMP_TIMEOUT or auto default)
        style: Decompiler style: decompile, normalize, paramid or raw (default: "normalize")
        syntax_tree: Include the decompiler's syntax tree (default: False)
        with_addresses: Include the map from a decompiled line to its address (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The function, the hash of the snapshot, its timestamp and its line count
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = _decompile_option_params(style, syntax_tree, with_addresses, timeout)
    response = safe_post(port, f"functions/{address}/decompile/snapshot", {}, params)
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_diff(address: str, context: int = 3,
                   timeout: int = DEFAULT_DECOMPILATION_TIMEOUT,
                   style: str = "normalize", syntax_tree: bool = False,
                   with_addresses: bool = False, port: int | None = None) -> dict:
    """Diff the current decompilation of a function against its stored snapshot

    The snapshot has to exist: take one with functions_snapshot first.

    Args:
        address: The function address (hex format)
        context: How many unchanged lines are kept around a change (default: 3)
        timeout: Decompilation timeout in seconds (default: GHIDRA_DECOMP_TIMEOUT or auto default)
        style: Decompiler style: decompile, normalize, paramid or raw (default: "normalize")
        syntax_tree: Include the decompiler's syntax tree (default: False)
        with_addresses: Include the map from a decompiled line to its address (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The added, removed and changed counts, the lines of the diff and
              the hash and timestamp of the snapshot it was taken against
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = _decompile_option_params(style, syntax_tree, with_addresses, timeout)
    params["context"] = str(context)
    response = safe_get(port, f"functions/{address}/decompile/diff", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_job_start(address: str, timeout: int = DEFAULT_DECOMPILATION_TIMEOUT,
                        style: str = "normalize", syntax_tree: bool = False,
                        with_addresses: bool = False, port: int | None = None) -> dict:
    """Decompile a function in the background

    The call answers as soon as the job is running; the decompilation is
    picked up later with functions_job_status.

    Args:
        address: The function address (hex format)
        timeout: Decompilation timeout in seconds (default: GHIDRA_DECOMP_TIMEOUT or auto default)
        style: Decompiler style: decompile, normalize, paramid or raw (default: "normalize")
        syntax_tree: Include the decompiler's syntax tree (default: False)
        with_addresses: Include the map from a decompiled line to its address (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The id of the job and its state
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = _decompile_option_params(style, syntax_tree, with_addresses, timeout)
    response = safe_post(port, f"functions/{address}/decompile/jobs", {}, params)
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_job_status(job_id: str, port: int | None = None) -> dict:
    """The state of a background decompilation

    Args:
        job_id: The id functions_job_start answered with
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The id, the state (running, cancelling, done or failed), the
              error of a failed job and the decompilation of a finished one
    """
    if not job_id:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "The job_id parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_get(port, f"decompile/jobs/{quote(job_id, safe='')}")
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_job_cancel(job_id: str, port: int | None = None) -> dict:
    """Ask a background decompilation to stop

    Args:
        job_id: The id functions_job_start answered with
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The id of the job and the fact that the cancellation was asked for
    """
    if not job_id:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "The job_id parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_post(port, f"decompile/jobs/{quote(job_id, safe='')}/cancel", {})
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_struct_suggestions(address: str, timeout: int = DEFAULT_DECOMPILATION_TIMEOUT,
                                 port: int | None = None) -> dict:
    """The struct layout a function's memory accesses suggest

    The accesses of the decompiled function are grouped by base address, so a
    struct that is not in the program yet can be written down from what the
    code reads and writes.

    Args:
        address: The function address (hex format)
        timeout: Decompilation timeout in seconds (default: GHIDRA_DECOMP_TIMEOUT or auto default)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The function and the suggested structs with their fields
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_get(port, f"functions/{address}/struct-suggestions",
                        {"timeout": str(timeout)})
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_analyze(name: str | None = None, address: str | None = None,
                      xref_limit: int = 50, port: int | None = None) -> dict:
    """Everything about one function, in one call

    The pieces were all there - the decompilation, the callers, the callees,
    the references - and an agent that had just found a function paid a
    round trip for each one.

    Args:
        name: The function name (fully-qualified)
        address: The function address (hex)
        xref_limit: How many references to return (default: 50)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The function, its decompilation, its callers, its callees and
              the references to it
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    if address:
        info = safe_get(port, f"functions/{quote(address)}")
    else:
        info = safe_get(port, f"functions/by-name/{quote(name)}")

    if not info.get("success", False):
        return info

    function = info.get("result") or {}
    resolved = function.get("address") or address
    if not resolved:
        return {
            "success": False,
            "error": {
                "code": "FUNCTION_NOT_FOUND",
                "message": f"The function '{name or address}' has no address"
            },
            "timestamp": int(time.time() * 1000)
        }

    decompile = safe_get(port, f"functions/{quote(resolved)}/decompile")
    callers = safe_get(port, f"analysis/callers/{quote(resolved)}")
    callees = safe_get(port, f"analysis/callees/{quote(resolved)}")
    xrefs = safe_get(port, "xrefs", {"to_addr": resolved, "limit": xref_limit})

    decompiled = decompile.get("result") or {}

    def _result_of(response: dict) -> list:
        payload = response.get("result")
        return payload if isinstance(payload, list) else []

    return {
        "success": True,
        "result": {
            "function": function,
            "decompilation": decompiled.get("decompilation"),
            "decompileError": decompiled.get("errorMessage"),
            "callers": _result_of(callers),
            "callees": _result_of(callees),
            "xrefs": _result_of(xrefs),
        }
    }

@mcp.tool()
@text_output
def functions_disassemble(name: str | None = None, address: str | None = None, offset: int = 0, limit: int = 100, port: int | None = None) -> dict:
    """Get disassembly for a function

    Args:
        name: Function fully-qualified name (e.g. "FOM::Read"; a bare name matches the global namespace only), mutually exclusive with address
        address: Function address in hex format (mutually exclusive with name)
        offset: Number of instructions to skip (default 0)
        limit: Maximum number of instructions per page (default 100, server max 1000).
            Long functions are paginated; the text output footer reports the total
            instruction count and the next offset to fetch the rest.
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Contains function information and disassembly text
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    if address:
        endpoint = f"functions/{address}/disassembly"
    else:
        endpoint = f"functions/by-name/{quote(name)}/disassembly"

    params = {}
    if offset > 0:
        params["offset"] = offset
    if limit > 0:
        params["limit"] = limit

    response = safe_get(port, endpoint, params)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_create(address: str, port: int | None = None) -> dict:
    """Create a new function at the specified address
    
    Args:
        address: Memory address in hex format where function starts
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Operation result with the created function information
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    payload = {
        "address": address
    }
    
    response = safe_post(port, "functions", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_rename(old_name: str | None = None, address: str | None = None, new_name: str = "", port: int | None = None) -> dict:
    """Rename a function
    
    Args:
        old_name: Current fully-qualified function name (e.g. "FOM::Read"; bare = global only), mutually exclusive with address
        address: Function address in hex format (mutually exclusive with name)
        new_name: New fully-qualified name; "A::B::foo" moves into namespace A::B (created if absent), a leading "::" or "Global::" moves to the global namespace, a bare name keeps the current namespace
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Operation result with the updated function information
    """
    if not (old_name or address) or not new_name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either old_name or address, and new_name parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    payload = {
        "name": new_name
    }
    
    if address:
        endpoint = f"functions/{address}"
    else:
        endpoint = f"functions/by-name/{quote(old_name)}"
    
    response = safe_patch(port, endpoint, payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_set_signature(name: str | None = None, address: str | None = None, signature: str = "", port: int | None = None) -> dict:
    """Set function signature/prototype
    
    Args:
        name: Function fully-qualified name (e.g. "FOM::Read"; a bare name matches the global namespace only), mutually exclusive with address
        address: Function address in hex format (mutually exclusive with name)
        signature: New function signature (e.g., "int func(char *data, int size)")
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Operation result with the updated function information
    """
    if not (name or address) or not signature:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address, and signature parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    payload = {
        "signature": signature
    }
    
    if address:
        endpoint = f"functions/{address}"
    else:
        endpoint = f"functions/by-name/{quote(name)}"
    
    response = safe_patch(port, endpoint, payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_delete(name: str | None = None, address: str | None = None, port: int | None = None) -> dict:
    """Delete a function

    Args:
        name: Function fully-qualified name (e.g. "FOM::Read"; a bare name matches the global namespace only), mutually exclusive with address
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with deletion status
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    if address:
        endpoint = f"functions/{address}"
    else:
        endpoint = f"functions/by-name/{quote(name)}"

    response = safe_delete(port, endpoint)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_update_variable(address: str, variable_name: str,
                              new_name: str | None = None, new_data_type: str | None = None,
                              port: int | None = None) -> dict:
    """Update a local variable in a function

    Args:
        address: Function address in hex format
        variable_name: Existing variable name
        new_name: New variable name (optional)
        new_data_type: New variable data type (optional)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result
    """
    if not address or not variable_name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "address and variable_name parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not new_name and not new_data_type:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "At least one of new_name or new_data_type must be provided"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {}
    if new_name:
        payload["name"] = new_name
    if new_data_type:
        payload["data_type"] = new_data_type

    endpoint = f"functions/{address}/variables/{quote(variable_name)}"
    response = safe_patch(port, endpoint, payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_get_variables(name: str | None = None, address: str | None = None, port: int | None = None) -> dict:
    """Get variables for a function
    
    Args:
        name: Function fully-qualified name (e.g. "FOM::Read"; a bare name matches the global namespace only), mutually exclusive with address
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Contains function information and list of variables
    """
    if not name and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    if address:
        endpoint = f"functions/{address}/variables"
    else:
        endpoint = f"functions/by-name/{quote(name)}/variables"
    
    response = safe_get(port, endpoint)
    return simplify_response(response)

# Memory tools
@mcp.tool()
@text_output
def memory_read(address: str, length: int = 16, format: str = "hex", segment: str | None = None,
                port: int | None = None) -> dict:
    """Read bytes from memory

    Args:
        address: Memory address in hex format
        length: Number of bytes to read (default: 16)
        format: Output format - "hex", "base64", or "string" (default: "hex")
        segment: Optional memory segment/overlay name to qualify the address (e.g. "runtime")
        port: Specific Ghidra instance port (optional)
    
    Returns:
        dict: {
            "address": original address,
            "length": bytes read,
            "format": output format,
            "hexBytes": the memory contents as hex string,
            "rawBytes": the memory contents as base64 string,
            "timestamp": response timestamp
        }
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    # GET /memory is the block list; the read endpoint is GET /memory/{address}.
    params = {
        "length": length,
        "format": format
    }
    if segment and ":" not in address:
        address = f"{segment}:{address}"

    response = safe_get(port, f"memory/{quote(address, safe=':')}", params)
    simplified = simplify_response(response)

    # Ensure the result is simple and directly usable
    if "result" in simplified and isinstance(simplified["result"], dict):
        result = simplified["result"]

        memory_info = {
            "success": True,
            "address": result.get("address", address),
            "length": result.get("length", result.get("bytesRead", length)),
            "format": format,
            "timestamp": simplified.get("timestamp", int(time.time() * 1000))
        }

        # Server sends "hex" (hex string) or "bytes" (int array); accept the
        # legacy field names too for older plugin builds.
        if "hex" in result:
            memory_info["hexBytes"] = result["hex"]
        elif "hexBytes" in result:
            memory_info["hexBytes"] = result["hexBytes"]
        if "bytes" in result:
            memory_info["bytes"] = result["bytes"]
        if "rawBytes" in result:
            memory_info["rawBytes"] = result["rawBytes"]
        elif "bytes" in result and isinstance(result["bytes"], list):
            # The server answers with an int array; the tool promises base64.
            try:
                memory_info["rawBytes"] = base64.b64encode(
                    bytes(int(b) & 0xFF for b in result["bytes"])
                ).decode("ascii")
            except (TypeError, ValueError):
                pass
        elif isinstance(memory_info.get("hexBytes"), str):
            # The server answers with hex; the tool promises base64 as well.
            try:
                memory_info["rawBytes"] = base64.b64encode(
                    bytes.fromhex(memory_info["hexBytes"])
                ).decode("ascii")
            except ValueError:
                pass
        if "block" in result:
            memory_info["block"] = result["block"]
            memory_info["permissions"] = result.get("permissions")

        return memory_info

    return simplified

@mcp.tool()
@text_output
def memory_write(address: str, bytes_data: str, format: str = "hex", port: int | None = None) -> dict:
    """Write bytes to memory (use with caution)
    
    Args:
        address: Memory address in hex format
        bytes_data: Data to write (format depends on 'format' parameter)
        format: Input format - "hex", "base64", or "string" (default: "hex")
        port: Specific Ghidra instance port (optional)
    
    Returns:
        dict: Operation result with success status
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    if not bytes_data:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Bytes parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    # The server only understands hex (it strips non-hex chars from the payload,
    # which would silently corrupt base64/string input). Convert client-side.
    if format == "base64":
        try:
            bytes_data = base64.b64decode(bytes_data).hex()
        except Exception as e:
            return {
                "success": False,
                "error": {"code": "INVALID_BASE64", "message": f"Invalid base64 data: {e}"},
                "timestamp": int(time.time() * 1000)
            }
    elif format == "string":
        bytes_data = bytes_data.encode("utf-8").hex()
    elif format == "hex":
        cleaned = bytes_data.replace(" ", "")
        if len(cleaned) % 2 != 0 or any(c not in "0123456789abcdefABCDEF" for c in cleaned):
            return {
                "success": False,
                "error": {"code": "INVALID_HEX", "message": "bytes_data must be an even-length hex string"},
                "timestamp": int(time.time() * 1000)
            }
        bytes_data = cleaned

    payload = {
        "bytes": bytes_data,
        "format": "hex"
    }

    # Memory write is handled by ProgramEndpoints, not MemoryEndpoints
    response = safe_patch(port, f"programs/current/memory/{address}", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def memory_disassemble(address: str, limit: int = 50, offset: int = 0, port: int | None = None) -> dict:
    """Disassemble instructions at an arbitrary address (not tied to a function)

    Args:
        address: Start address in hex format
        limit: Number of instructions to return (default: 50)
        offset: Number of instructions to skip (default: 0)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Contains instructions list with address, bytes, mnemonic, operands
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = {"limit": limit}
    if offset > 0:
        params["offset"] = offset

    response = safe_get(port, f"memory/{address}/disassembly", params)
    return simplify_response(response)

# Xrefs tools
@mcp.tool()
@text_output
def xrefs_list(to_addr: str | None = None, from_addr: str | None = None, type: str | None = None,
              offset: int = 0, limit: int = 100, port: int | None = None) -> dict:
    """List cross-references with filtering and pagination
    
    Args:
        to_addr: Filter references to this address (hexadecimal)
        from_addr: Filter references from this address (hexadecimal)  
        type: Filter by reference type (e.g. "CALL", "READ", "WRITE")
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)
    
    Returns:
        dict: Cross-references matching the filters
    """
    # At least one of the address parameters must be provided
    if not to_addr and not from_addr:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER", 
                "message": "Either to_addr or from_addr parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    params = {
        "offset": offset,
        "limit": limit,
    }
    if to_addr:
        params["to_addr"] = to_addr
    if from_addr:
        params["from_addr"] = from_addr
    if type:
        params["type"] = type

    response = safe_get(port, "xrefs", params)
    simplified = simplify_response(response)

    # Ensure we maintain pagination metadata
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)

    return simplified


@mcp.tool()
@text_output
def xrefs_find_by_name(name: str, offset: int = 0, limit: int = 100,
                       port: int | None = None) -> dict:
    """Find the cross-references to a symbol, by name

    The xrefs are addressed by address, so an agent holding a name had to
    resolve it first and then ask again. This does both in one call.

    Args:
        name: The symbol name (e.g. "strlen"). A bare name matches every
              namespace; a qualified name ("NS::strlen") matches that one.
        offset: Pagination offset (default: 0)
        limit: Maximum references to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The symbols that carry the name, and the references to them
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "The name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = {
        "offset": offset,
        "limit": limit,
    }

    response = safe_get(port, f"xrefs/to-name/{quote(name)}", params)
    return simplify_response(response)

# Data tools
@mcp.tool()
@text_output
def data_list(offset: int = 0, limit: int = 100, addr: str | None = None,
            name: str | None = None, name_contains: str | None = None, type: str | None = None,
            port: int | None = None) -> dict:
    """List data items with filtering and pagination
    
    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        addr: Filter by address (hexadecimal)
        name: Exact name match filter (case-sensitive)
        name_contains: Substring name filter (case-insensitive)
        type: Filter by data type (e.g. "string", "dword")
        port: Specific Ghidra instance port (optional)
    
    Returns:
        dict: Data items matching the filters. For address lookups, returns
              defined data first and falls back to symbol labels if no defined
              data exists at that address.
    """
    port = _get_instance_port(port)
    
    # Address lookup has its own route; the /data list filters are label-based.
    if addr:
        response = safe_get(port, f"data/{quote(addr)}", {})
        simplified = simplify_response(response)
        if isinstance(simplified, dict) and simplified.get("success") and "result" in simplified:
            # normalize single item to a list so formatters keep working
            if isinstance(simplified["result"], dict):
                simplified["result"] = [simplified["result"]]
            simplified.setdefault("size", len(simplified["result"]))
        return simplified

    params = {
        "offset": offset,
        "limit": limit,
    }
    # Server filters are label/label_contains; map the friendlier arg names.
    if name:
        params["label"] = name
    if name_contains:
        params["label_contains"] = name_contains
    if type:
        params["type"] = type

    response = safe_get(port, "data", params)
    simplified = simplify_response(response)
    
    # Ensure we maintain pagination metadata
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    
    return simplified

@mcp.tool()
@text_output
def data_create(address: str, data_type: str, size: int | None = None, port: int | None = None) -> dict:
    """Define a new data item at the specified address
    
    Args:
        address: Memory address in hex format
        data_type: Data type (e.g. "string", "dword", "byte")
        size: Optional size in bytes for the data item
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Operation result with the created data information
    """
    if not address or not data_type:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address and data_type parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    payload = {"type": data_type}
    if size is not None:
        payload["size"] = size

    response = safe_post(port, f"data/{address}", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def data_list_strings(offset: int = 0, limit: int = 2000, filter: str | None = None, port: int | None = None) -> dict:
    """List all defined strings in the binary with their memory addresses
    
    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum strings to return (default: 2000)
        filter: Optional string content filter
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: List of string data with addresses, values, and metadata
    """
    port = _get_instance_port(port)
    
    params = {
        "offset": offset,
        "limit": limit,
    }
    
    if filter:
        params["filter"] = filter
    
    response = safe_get(port, "strings", params)
    return simplify_response(response)

@mcp.tool()
@text_output
def data_rename(address: str, name: str, port: int | None = None) -> dict:
    """Rename a data item
    
    Args:
        address: Memory address in hex format
        name: New name for the data item
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Operation result with the updated data information
    """
    if not address or not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address and name parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)

    response = safe_patch(port, f"data/{address}", {"name": name})
    return simplify_response(response)

@mcp.tool()
@text_output
def data_delete(address: str, port: int | None = None) -> dict:
    """Delete data at the specified address
    
    Args:
        address: Memory address in hex format
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Operation result
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)

    response = safe_delete(port, f"data/{address}")
    return simplify_response(response)

@mcp.tool()
@text_output
def data_set_type(address: str, data_type: str, port: int | None = None) -> dict:
    """Set the data type of a data item
    
    Args:
        address: Memory address in hex format
        data_type: Data type name (e.g. "uint32_t", "char[10]")
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Operation result with the updated data information
    """
    if not address or not data_type:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address and data_type parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)

    response = safe_patch(port, f"data/{address}/type", {"type": data_type})
    return simplify_response(response)

# Scalar tools
@mcp.tool()
@text_output
def scalars_search(value: str, in_function: str | None = None, to_function: str | None = None,
                   offset: int = 0, limit: int = 100, port: int | None = None) -> dict:
    """Search for occurrences of a specific scalar (constant) value in instructions

    Finds where a constant appears as an instruction operand, like Ghidra's "Search For
    Scalars". For a named constant, resolve its value with data_list / datatypes first.

    Args:
        value: The scalar value to search for (hex "0x..." or decimal)
        in_function: Only matches inside functions whose name contains this substring
            (case-insensitive). Strongly preferred on large binaries: it scans only the
            matching functions instead of the whole program.
        to_function: Only matches where the instruction feeds a nearby call to a function
            whose name contains this substring (e.g. find the 0 passed to memset).
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Scalar occurrences with address, instruction, and function context. On a large
        program an unfiltered or to_function search may report scanTruncated when it hits a
        time budget; narrow it with in_function for complete results.
    """
    port = _get_instance_port(port)

    params = {"value": value, "offset": offset, "limit": limit}
    if in_function:
        params["in_function"] = in_function
    if to_function:
        params["to_function"] = to_function

    response = safe_get(port, "scalars", params)
    return simplify_response(response)

# Struct tools
@mcp.tool()
@text_output
def structs_list(offset: int = 0, limit: int = 100, category: str | None = None, port: int | None = None) -> dict:
    """List all struct data types in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        category: Filter by category path (e.g. "/winapi")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of structs with name, size, and field count
    """
    port = _get_instance_port(port)

    params = {
        "offset": offset,
        "limit": limit,
    }
    if category:
        params["category"] = category

    response = safe_get(port, "structs", params)
    simplified = simplify_response(response)

    # Ensure we maintain pagination metadata
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)

    return simplified

@mcp.tool()
@text_output
def structs_get(name: str, port: int | None = None) -> dict:
    """Get detailed information about a specific struct including all fields

    Args:
        name: Struct name
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Struct details including all fields with their names, types, and offsets
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Struct name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_get(port, f"structs/{quote(name)}")
    return simplify_response(response)

@mcp.tool()
@text_output
def structs_create(name: str, category: str | None = None, size: int | None = None,
                   description: str | None = None, port: int | None = None) -> dict:
    """Create a new struct data type

    Args:
        name: Name for the new struct
        category: Category path for the struct (e.g. "/custom")
        size: Optional initial struct size in bytes
        description: Optional description for the struct
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Created struct information
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Struct name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {"name": name}
    if category:
        payload["category"] = category
    if size is not None:
        payload["size"] = size
    if description:
        payload["description"] = description

    response = safe_post(port, "structs", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def structs_add_field(struct_name: str, field_name: str, field_type: str,
                     offset: int | None = None, comment: str | None = None, port: int | None = None) -> dict:
    """Add a field to an existing struct

    Args:
        struct_name: Name of the struct to modify
        field_name: Name for the new field
        field_type: Data type for the field (e.g. "int", "char", "pointer")
        offset: Specific offset to insert field (optional, appends to end if not specified)
        comment: Optional comment for the field
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with updated struct size and field information
    """
    if not struct_name or not field_name or not field_type:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "struct_name, field_name, and field_type parameters are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {
        "name": field_name,
        "type": field_type
    }
    if offset is not None:
        payload["offset"] = offset
    if comment:
        payload["comment"] = comment

    response = safe_post(port, f"structs/{quote(struct_name)}/fields", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def structs_update_field(struct_name: str, field_name: str | None = None, field_offset: int | None = None,
                        new_name: str | None = None, new_type: str | None = None, new_comment: str | None = None,
                        port: int | None = None) -> dict:
    """Update an existing field in a struct (change name, type, or comment)

    Args:
        struct_name: Name of the struct to modify
        field_name: Name of the field to update (use this OR field_offset)
        field_offset: Offset of the field to update (use this OR field_name)
        new_name: New name for the field (optional)
        new_type: New data type for the field (optional, e.g. "int", "pointer")
        new_comment: New comment for the field (optional)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with old and new field values
    """
    if not struct_name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "struct_name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not field_name and field_offset is None:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either field_name or field_offset must be provided"
            },
            "timestamp": int(time.time() * 1000)
        }

    if not new_name and not new_type and new_comment is None:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "At least one of new_name, new_type, or new_comment must be provided"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    # Identify field by offset (preferred) or name
    field_id = str(field_offset) if field_offset is not None else quote(field_name)

    payload = {}
    if new_name:
        payload["name"] = new_name
    if new_type:
        payload["type"] = new_type
    if new_comment is not None:
        payload["comment"] = new_comment

    response = safe_patch(port, f"structs/{quote(struct_name)}/fields/{field_id}", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def structs_delete(name: str, port: int | None = None) -> dict:
    """Delete a struct data type

    Args:
        name: Name of the struct to delete
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result confirming deletion
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Struct name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_delete(port, f"structs/{quote(name)}")
    return simplify_response(response)

# Analysis tools
@mcp.tool()
@text_output
def analysis_run(port: int | None = None, analysis_options: dict | None = None, background: bool | None = None) -> dict:
    """Run analysis on the current program
    
    Args:
        analysis_options: Dictionary of analysis options to enable/disable
                         (e.g. {"background": True, "functionRecovery": True})
        background: Convenience override for background analysis execution
        port: Specific Ghidra instance port (optional)
    
    Returns:
        dict: Analysis operation result with status
    """
    port = _get_instance_port(port)
    payload = dict(analysis_options or {})
    if background is not None:
        payload["background"] = str(background).lower()
    if "background" not in payload:
        payload["background"] = "true"

    response = safe_post(port, "analysis/run", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def analysis_get_callgraph(name: str | None = None, address: str | None = None, max_depth: int = 3, port: int | None = None) -> dict:
    """Get function call graph visualization data

    Args:
        name: Starting function fully-qualified name (e.g. "FOM::Read"; bare = global only), mutually exclusive with address
        address: Starting function address (mutually exclusive with name)
        max_depth: Maximum call depth to analyze (default: 3). Increase for deeper call chains (e.g., 10-15 for complex functions)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Graph data with nodes and edges
    """
    port = _get_instance_port(port)
    
    # Server reads "depth"; send both for compatibility with older builds.
    params = {"depth": max_depth, "max_depth": max_depth}

    # Explicitly pass either name or address parameter based on what was provided
    if address:
        params["address"] = address
    elif name:
        params["name"] = name
    else:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Either name or address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    response = safe_get(port, "analysis/callgraph", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def analysis_trace_call_path(from_function: str, to_function: str,
                             max_depth: int = 8, port: int | None = None) -> dict:
    """Trace how one function reaches another

    The call graph says who calls whom; this answers the question an agent
    asks when it holds the two ends: how does A reach B.

    Args:
        from_function: Where the path starts — a function name or an address
        to_function: Where the path must end — a function name or an address
        max_depth: Maximum number of hops to look for (default: 8, the server
            accepts at most 16)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The shortest call path found, or the reason there is none
    """
    if not from_function or not to_function:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Both from_function and to_function are required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = {
        "from": from_function,
        "to": to_function,
        "max_depth": max_depth
    }

    response = safe_get(port, "analysis/call-path", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def analysis_callers(address: str, offset: int = 0, limit: int = 100,
                     port: int | None = None) -> dict:
    """Get the functions that call this function

    The call graph says who calls whom; this answers the one question an
    agent asks about a single address: who reaches it.

    Args:
        address: The function address (hex)
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The functions that call it, one page of them
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "The address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_get(port, f"analysis/callers/{quote(address)}",
                        params={"offset": offset, "limit": limit})
    return simplify_response(response)


@mcp.tool()
@text_output
def analysis_callees(address: str, offset: int = 0, limit: int = 100,
                     port: int | None = None) -> dict:
    """Get the functions this function calls

    Args:
        address: The function address (hex)
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The functions it calls, one page of them
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "The address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_get(port, f"analysis/callees/{quote(address)}",
                        params={"offset": offset, "limit": limit})
    return simplify_response(response)

@mcp.tool()
@text_output
def analysis_get_dataflow(address: str, direction: str = "forward", max_steps: int = 50, port: int | None = None) -> dict:
    """Perform data flow analysis from an address
    
    Args:
        address: Starting address in hex format
        direction: "forward" or "backward" (default: "forward")
        max_steps: Maximum analysis steps (default: 50)
        port: Specific Ghidra instance port (optional)
        
    Returns:
        dict: Data flow analysis results
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }
    
    port = _get_instance_port(port)
    
    params = {
        "address": address,
        "direction": direction,
        "max_steps": max_steps
    }
    
    response = safe_get(port, "analysis/dataflow", params)
    return simplify_response(response)

@mcp.tool()
@text_output
def ui_get_current_address(port: int | None = None) -> dict:
    """Get the address currently selected in Ghidra's UI

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        Dict containing address information or error
    """
    port = _get_instance_port(port)
    response = safe_get(port, "address")
    return simplify_response(response)

@mcp.tool()
@text_output
def ui_get_current_function(port: int | None = None) -> dict:
    """Get the function currently selected in Ghidra's UI

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        Dict containing function information or error
    """
    port = _get_instance_port(port)
    response = safe_get(port, "function")
    return simplify_response(response)

@mcp.tool()
@text_output
def comments_set(address: str, comment: str = "", comment_type: str = "plate", port: int | None = None) -> dict:
    """Set a comment at the specified address

    Args:
        address: Memory address in hex format
        comment: Comment text (empty string removes comment)
        comment_type: Type of comment - "plate", "pre", "post", "eol", "repeatable" (default: "plate")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    payload = {
        "comment": comment
    }

    response = safe_post(port, f"memory/{address}/comments/{comment_type}", payload)
    return simplify_response(response)

@mcp.tool()
@text_output
def comments_get(address: str, comment_type: str = "plate", port: int | None = None) -> dict:
    """Get a comment at the specified address

    Args:
        address: Memory address in hex format
        comment_type: Type of comment - "plate", "pre", "post", "eol", "repeatable"
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result containing comment text
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    response = safe_get(port, f"memory/{address}/comments/{comment_type}")
    return simplify_response(response)

@mcp.tool()
@text_output
def functions_set_comment(address: str, comment: str = "", port: int | None = None) -> dict:
    """Set a decompiler-friendly comment (tries function comment, falls back to pre-comment)

    Args:
        address: Memory address in hex format (preferably function entry point)
        comment: Comment text (empty string removes comment)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "Address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port_to_use = _get_instance_port(port)

    # Try setting as a function comment first using PATCH
    try:
        func_patch_payload = {
            "comment": comment
        }
        patch_response = safe_patch(port_to_use, f"functions/{address}", func_patch_payload)
        if patch_response.get("success", False):
            return simplify_response(patch_response) # Success setting function comment
        else:
             print(f"Note: Failed to set function comment via PATCH on {address}, falling back. Error: {patch_response.get('error')}", file=sys.stderr)
    except Exception as e:
        print(f"Exception trying function comment PATCH: {e}. Falling back.", file=sys.stderr)
        # Fall through to set pre-comment if PATCH fails

    # Fallback: Set as a "pre" comment using the comments_set tool
    print(f"Falling back to setting 'pre' comment for address {address}", file=sys.stderr)
    return comments_set(address=address, comment=comment, comment_type="pre", port=port_to_use)


# ================= Program-wide search and batch edits =================
# One query across the program, and many edits in one transaction. Both are
# endpoints of their own on the server, so both are tools of their own here.


def _search_kinds_text(value: Any) -> Any:
    """Take the search kinds as one piece of text.

    A client that hands over a list of kinds flattens it, and every value of
    the list arrives as a string. The text is the form nothing gets in the way
    of, so the schema asks for it; a list is still accepted, for the clients
    that deliver one.
    """
    if isinstance(value, (list, tuple)):
        return ",".join(str(item).strip() for item in value if str(item).strip())
    return value


# The kinds to search, as comma-separated text.
SearchKindsText = Annotated[str, BeforeValidator(_search_kinds_text)]


@mcp.tool()
@text_output
def search_query(query: str, kinds: SearchKindsText | None = None, limit: int = 100,
                 port: int | None = None) -> dict:
    """Search the program for functions, symbols, strings, comments and bytes

    One query across the program: the kinds decide what is searched, and every
    hit carries its kind, its name, its address and the snippet that matched.

    Args:
        query: The text to look for
        kinds: What to search, comma-separated: functions, symbols, strings,
               comments, bytes (default: all of them)
        limit: Maximum number of hits to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The query, the kinds searched, the count per kind and the hits
    """
    if not query or not str(query).strip():
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "The query parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    params = {"q": str(query)}
    kinds_text = str(kinds or "").strip()
    if kinds_text:
        params["kinds"] = kinds_text
    params["limit"] = limit

    response = safe_get(port, "search", params)
    return simplify_response(response)


def _batch_operations_text(value: Any) -> Any:
    """Take the batch operations as one piece of text.

    A client that hands over a list of operation objects flattens it, and
    every value of the list arrives as a string. The text is the form nothing
    gets in the way of, so the schema asks for it; a list is still accepted,
    for the clients that deliver one.
    """
    if isinstance(value, (list, tuple)):
        return json.dumps(list(value))
    return value


# The operations of a batch, as JSON text. The schema says string on purpose,
# the same way functions_batch_decompile and scripts_run do.
BatchOperationsText = Annotated[str, BeforeValidator(_batch_operations_text)]


def _parse_batch_operations(text: str) -> list[dict]:
    """The batch operations, from JSON text.

    Args:
        text: JSON text ('[{"op": "rename_function", "address": "0x401000"}]')

    Returns:
        list[dict]: The operations, in order.

    Raises:
        ValueError: when the text is not JSON, not a list, or holds an entry
                    that is not an operation object.
    """
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"the operations are not valid JSON: {exc}") from exc

    if not isinstance(parsed, list):
        raise ValueError("the operations must be a JSON array of operation objects")

    for index, operation in enumerate(parsed):
        if not isinstance(operation, dict):
            raise ValueError(f"operation {index} is not an object")
        if not str(operation.get("op") or "").strip():
            raise ValueError(f"operation {index} has no op")

    return parsed


@mcp.tool()
@text_output
def batch_run(operations: BatchOperationsText, stop_on_error: bool = True,
              port: int | None = None) -> dict:
    """Apply many analysis edits in one transaction

    The operations run in the order they are given. With stop_on_error (the
    default) the first failure rolls the whole batch back; without it the
    batch carries on and every failure is reported on its own.

    The ops and the arguments they take:
      rename_function{address,new_name}, set_function_comment{address,comment},
      set_function_signature{address,signature}, create_function{address,name},
      delete_function{address}, rename_data{address,name},
      set_data_type{address,data_type}, rename_symbol{address,new_name},
      delete_symbol{address}, create_struct{name,category,size,description},
      add_struct_field{struct_name,field_name,field_type,offset,comment},
      delete_struct{name}, set_comment{address,comment_type,comment},
      write_memory{address,bytes}

    Args:
        operations: JSON text array of the operations to apply
        stop_on_error: Roll the batch back on the first failure (default: True)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: How many operations were applied, how many failed, whether the
              batch was rolled back, and one entry per operation
    """
    try:
        wanted = _parse_batch_operations(operations)
    except ValueError as e:
        return {
            "success": False,
            "error": {
                "code": "INVALID_OPERATIONS",
                "message": str(e)
            },
            "timestamp": int(time.time() * 1000)
        }

    if not wanted:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "The operations parameter is required - a JSON array with at least one operation"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    payload = {"operations": wanted, "stopOnError": stop_on_error}
    response = safe_post(port, "batch", payload)
    return simplify_response(response)


# ================= Kuna tools =================
# Kuna is a standalone decompiler CLI. These tools drive it on the machine
# where the bridge runs: they need no Ghidra instance and never touch the
# REST API. The integration is opt-in (see the Kuna integration section).

@mcp.tool()
@text_output
def kuna_status() -> dict:
    """Report whether the Kuna integration is enabled and ready to use.

    Kuna (https://github.com/Noelo-Lab/kuna) is a standalone decompiler CLI
    that the bridge drives directly, so the kuna_* tools need no running
    Ghidra instance and work with any Ghidra version.

    The integration is opt-in, because it lets the bridge run a program on
    the host: enable it with the GHYDRA_KUNA=1 environment variable, or with
    "kuna": {"enabled": true} in ~/.ghydra/config.json. The config file wins
    when both are set.

    The report carries two lists: the export jobs this bridge process knows
    about, and the exports on disk. The second one outlives the bridge, and
    is what the kuna://export/ resources are addressed by.

    Returns:
        dict: 'enabled', the resolved binary path and version, where the
              opt-in came from, the export jobs known to this bridge and the
              exports on disk
    """
    config = _kuna_config()
    if config.get("enabled") is not None:
        source = "the config file"
    elif KUNA_ENV_ENABLED in os.environ:
        source = f"${KUNA_ENV_ENABLED}"
    else:
        source = "nothing (the integration is off)"

    executable = _kuna_binary()
    version = None
    if executable:
        outcome = _kuna_run(["--version"], timeout=30)
        if outcome["code"] == 0:
            version = outcome["stdout"].strip() or None

    with _kuna_jobs_lock:
        jobs = [_kuna_job_view(job) for job in _kuna_jobs.values()]

    return {
        "success": True,
        "result": {
            "enabled": _kuna_enabled(),
            "source": source,
            "binary": executable,
            "version": version,
            "config_file": KUNA_CONFIG_FILE,
            "work_dir": KUNA_WORK_DIR,
            "jobs": jobs,
            "exports": _kuna_list_exports(),
        },
    }


@mcp.tool()
@text_output
def kuna_summary(binary_path: str, mode: str | None = None) -> dict:
    """Summarize a binary: function count, entry point, reachability, size.

    This is the cheapest way to size up an image. It still loads and
    analyses the whole binary, so a large file costs seconds - for a full
    analysis, start an export with kuna_export_start and read the result
    from disk.

    Args:
        binary_path: Path to the executable to analyze
        mode: Optional kuna mode preset (auto, reliable, aggressive, fast)

    Returns:
        dict: The kuna summary document
    """
    guard = _kuna_guard()
    if guard:
        return guard

    target = _kuna_target(binary_path)
    if isinstance(target, dict):
        return target

    args = ["functions", target, "--summary", "--json"]
    if mode:
        args += ["--mode", mode]
    return _kuna_json(args)


@mcp.tool()
@text_output
def kuna_functions(binary_path: str, name_filter: str | None = None,
                   offset: int = 0, limit: int = 100) -> dict:
    """List the functions kuna recovered from a binary.

    Args:
        binary_path: Path to the executable to analyze
        name_filter: Optional case-insensitive substring filter on the name
        offset: Pagination offset
        limit: Maximum number of functions to return

    Returns:
        dict: The function list, with 'meta.total' holding the full count
    """
    guard = _kuna_guard()
    if guard:
        return guard

    target = _kuna_target(binary_path)
    if isinstance(target, dict):
        return target

    outcome = _kuna_json(["functions", target, "--json"])
    if not outcome.get("success"):
        return outcome

    result = outcome["result"]
    functions = result.get("functions", []) if isinstance(result, dict) else []
    if name_filter:
        needle = name_filter.lower()
        functions = [fn for fn in functions if needle in str(fn.get("name", "")).lower()]

    total = len(functions)
    window = functions[offset:offset + limit]
    return {
        "success": True,
        "result": window,
        "meta": {"total": total, "offset": offset, "limit": limit},
    }


@mcp.tool()
@text_output
def kuna_decompile(binary_path: str, function: str, addr: bool = False,
                   mode: str | None = None, max_lines: int | None = None) -> dict:
    """Decompile one function with kuna.

    Args:
        binary_path: Path to the executable
        function: Function name, or an address when addr is true
        addr: Treat the target as an address instead of a name
        mode: Optional kuna mode preset (auto, reliable, aggressive, fast)
        max_lines: Optional cap on the number of returned lines

    Returns:
        dict: The decompiled function
    """
    guard = _kuna_guard()
    if guard:
        return guard

    target = _kuna_target(binary_path)
    if isinstance(target, dict):
        return target

    args = ["decompile", target, function, "--json"]
    if addr:
        args.append("--addr")
    if mode:
        args += ["--mode", mode]
    return _kuna_json(args)


@mcp.tool()
@text_output
def kuna_disassemble(binary_path: str, target: str, count: int | None = None,
                     bytes: int | None = None, addr: bool = False,
                     mode: str | None = None) -> dict:
    """Disassemble a function or an address range with kuna.

    Args:
        binary_path: Path to the executable
        target: Function name, address, or "0xstart-0xend" range
        count: Optional maximum number of instructions
        bytes: Optional maximum number of bytes
        addr: Treat the target as an address instead of a name
        mode: Optional kuna mode preset

    Returns:
        dict: The disassembled instructions
    """
    guard = _kuna_guard()
    if guard:
        return guard

    binary = _kuna_target(binary_path)
    if isinstance(binary, dict):
        return binary

    args = ["disassemble", binary, target, "--json"]
    if count is not None:
        args += ["--count", str(count)]
    if bytes is not None:
        args += ["--bytes", str(bytes)]
    if addr:
        args.append("--addr")
    if mode:
        args += ["--mode", mode]
    return _kuna_json(args)


@mcp.tool()
@text_output
def kuna_read(binary_path: str, target: str, bytes: int = 64,
              addr: bool = False) -> dict:
    """Read raw bytes with kuna, as a hex dump.

    Args:
        binary_path: Path to the executable
        target: Function name, address, or "0xstart-0xend" range
        bytes: Number of bytes to read
        addr: Treat the target as an address instead of a name

    Returns:
        dict: The bytes, as a hex dump
    """
    guard = _kuna_guard()
    if guard:
        return guard

    binary = _kuna_target(binary_path)
    if isinstance(binary, dict):
        return binary

    args = ["read", binary, target, "--bytes", str(bytes), "--json"]
    if addr:
        args.append("--addr")
    return _kuna_json(args)


@mcp.tool()
@text_output
def kuna_strings(binary_path: str, pattern: str, limit: int = 50,
                 min_length: int = 5, encoding: str = "ascii",
                 section: str | None = None) -> dict:
    """Search the strings of a binary with kuna.

    A filter is mandatory: an unfiltered scan of a large binary returns
    hundreds of kilobytes of text, which is noise for the caller.

    Args:
        binary_path: Path to the executable
        pattern: Regular expression the string must match
        limit: Maximum number of strings to return
        min_length: Minimum length of a string
        encoding: ascii, utf16 or all
        section: Optional section name to restrict the scan to

    Returns:
        dict: The matching strings, with the functions that reference them
    """
    guard = _kuna_guard()
    if guard:
        return guard

    if not pattern:
        return _kuna_error("pattern is required: an unfiltered string scan is too large to return")

    binary = _kuna_target(binary_path)
    if isinstance(binary, dict):
        return binary

    args = ["strings", binary, "--filter", pattern, "--min-length", str(min_length),
            "--encoding", encoding, "--json"]
    if section:
        args += ["--section", section]

    outcome = _kuna_json(args)
    if not outcome.get("success"):
        return outcome

    result = outcome["result"]
    strings = result.get("strings", []) if isinstance(result, dict) else []
    total = result.get("count", len(strings))
    trimmed = dict(result) if isinstance(result, dict) else {}
    trimmed["strings"] = strings[:limit]
    trimmed["count"] = total
    trimmed["returned"] = len(trimmed["strings"])
    return {"success": True, "result": trimmed}


@mcp.tool()
@text_output
def kuna_crypto(binary_path: str, algorithm: str | None = None,
                section: str | None = None) -> dict:
    """Scan a binary for crypto constants with kuna.

    Finds AES/SHA/MD5/CRC/TEA/Base64 constants and the functions that use
    them, which is where a cryptographic routine usually starts.

    Args:
        binary_path: Path to the executable
        algorithm: Optional algorithm name filter (e.g. AES, SHA)
        section: Optional section name to restrict the scan to

    Returns:
        dict: The constants found, with their referencing functions
    """
    guard = _kuna_guard()
    if guard:
        return guard

    binary = _kuna_target(binary_path)
    if isinstance(binary, dict):
        return binary

    args = ["crypto", binary, "--json"]
    if algorithm:
        args += ["--algorithm", algorithm]
    if section:
        args += ["--section", section]
    return _kuna_json(args)


@mcp.tool()
@text_output
def kuna_xrefs(binary_path: str, target: str, direction: str = "from",
               kind: str | None = None) -> dict:
    """Find the cross-references of a symbol or address with kuna.

    Args:
        binary_path: Path to the executable
        target: Function name or address
        direction: "from" (who references it) or "to" (what it references)
        kind: Optional reference kind filter (call, jump, data, read, write)

    Returns:
        dict: The cross-references
    """
    guard = _kuna_guard()
    if guard:
        return guard

    binary = _kuna_target(binary_path)
    if isinstance(binary, dict):
        return binary

    if direction not in ("from", "to"):
        return _kuna_error("direction must be 'from' or 'to'")

    args = ["xrefs", binary, f"--{direction}", target, "--json"]
    if kind:
        args += ["--kind", kind]
    return _kuna_json(args)


@mcp.tool()
@text_output
def kuna_unpack(binary_path: str, output: str | None = None) -> dict:
    """Unpack a UPX-packed executable with kuna.

    Args:
        binary_path: Path to the packed executable
        output: Optional path for the unpacked file

    Returns:
        dict: The unpack result
    """
    guard = _kuna_guard()
    if guard:
        return guard

    binary = _kuna_target(binary_path)
    if isinstance(binary, dict):
        return binary

    args = ["unpack", binary, "--json"]
    if output:
        args += ["-o", os.path.abspath(os.path.expanduser(output))]
    return _kuna_json(args)


@mcp.tool()
@text_output
def kuna_export_start(binary_path: str, functions: str | None = None,
                      jobs: str = "auto", job_id: str | None = None) -> dict:
    """Export a binary to disk with kuna, in the background.

    "kuna decompile-project" loads and analyses the image once, then writes
    the recovered C, the disassembly and an index.jsonl into a directory.
    That export is the cheap way to work on a large binary: every function is
    then read from the files on disk instead of paying the analysis cost
    again on each call.

    A complete export that already covers the request is reused instead of
    re-analysed, and the job record says so with "reused": true. The export
    directory is named after a digest of the path and the mtime, so the files
    on disk belong to this binary.

    The export can also be read as MCP resources, addressed by that digest:
    kuna://exports lists them, and kuna://export/{digest}/index.jsonl,
    kuna://export/{digest}/{function}.c and kuna://export/{digest}/{function}.asm
    serve the files themselves. Those URIs survive a restart of this bridge,
    which a job id does not.

    Args:
        binary_path: Path to the executable to export
        functions: Optional comma-separated function names to export
        jobs: Worker count for the export ("auto" by default)
        job_id: Optional id for the job (generated when omitted)

    Returns:
        dict: The job record: id, binary, directory and status
    """
    guard = _kuna_guard()
    if guard:
        return guard

    target = _kuna_target(binary_path)
    if isinstance(target, dict):
        return target

    executable = _kuna_binary()
    if not executable:
        return _kuna_error("the kuna binary was not found")

    work_dir = _kuna_work_dir(target)

    with _kuna_jobs_lock:
        for job in _kuna_jobs.values():
            if job["dir"] == work_dir and job["status"] == "running":
                return _kuna_error(
                    f"an export is already running for this binary (job {job['id']})"
                )

    try:
        os.makedirs(work_dir, exist_ok=True)
    except OSError as exc:
        return _kuna_error(
            f"could not create the export directory {work_dir}: {exc}", code="KUNA_IO"
        )

    # Reuse a complete export instead of paying the analysis again. Kuna loads
    # and analyses the whole image on every invocation, so a second export of
    # the same binary is the most expensive no-op there is. The digest covers
    # the path and the mtime, so the files on disk belong to this binary.
    state = _kuna_export_state(work_dir)
    if state and _kuna_export_covers(state, functions):
        if not _kuna_read_export_meta(work_dir):
            _kuna_write_export_meta(work_dir, target)
        _kuna_sync_resources()
        identifier = job_id or ("kuna-" + hashlib.sha256(
            f"{target}|{time.time()}".encode("utf-8")).hexdigest()[:8])
        now = time.time()
        job = {
            "id": identifier,
            "binary": target,
            "dir": work_dir,
            "status": "done",
            "started_at": now,
            "finished_at": now,
            "returncode": 0,
            "error": None,
            "pid": None,
            "reused": True,
            "functions": state["functions"],
            "failed": state["failed"],
        }
        with _kuna_jobs_lock:
            _kuna_jobs[identifier] = job
        return {"success": True, "result": _kuna_job_view(job)}

    args = ["decompile-project", target, "-o", work_dir, "--stream", "--jobs", str(jobs)]
    if functions:
        args += ["--functions", functions]

    identifier = job_id or ("kuna-" + hashlib.sha256(
        f"{target}|{time.time()}".encode("utf-8")).hexdigest()[:8])

    log_path = os.path.join(work_dir, "export.log")
    err_path = os.path.join(work_dir, "export.err")
    try:
        log_handle = open(log_path, "w", encoding="utf-8")
        err_handle = open(err_path, "w", encoding="utf-8")
    except OSError as exc:
        return _kuna_error(f"could not open the export logs: {exc}", code="KUNA_IO")

    try:
        process = subprocess.Popen(
            [executable, *args],
            stdout=log_handle,
            stderr=err_handle,
            stdin=subprocess.DEVNULL,
        )
    except OSError as exc:
        log_handle.close()
        err_handle.close()
        return _kuna_error(f"could not launch kuna: {exc}", code="KUNA_LAUNCH")

    job = {
        "id": identifier,
        "binary": target,
        "dir": work_dir,
        "status": "running",
        "started_at": time.time(),
        "finished_at": None,
        "returncode": None,
        "error": None,
        "pid": process.pid,
        "reused": False,
    }
    with _kuna_jobs_lock:
        _kuna_jobs[identifier] = job

    def _watch() -> None:
        returncode = process.wait()
        log_handle.close()
        err_handle.close()
        detail = None
        if returncode != 0:
            try:
                with open(err_path, "r", encoding="utf-8", errors="replace") as handle:
                    detail = handle.read().strip()[-2000:] or None
            except OSError:
                detail = None
        if returncode == 0:
            _kuna_write_export_meta(work_dir, target, functions=functions)
            _kuna_sync_resources()
        with _kuna_jobs_lock:
            job["status"] = "failed" if returncode != 0 else "done"
            job["returncode"] = returncode
            job["finished_at"] = time.time()
            job["error"] = detail

    threading.Thread(target=_watch, daemon=True, name=f"KunaExport-{identifier}").start()

    return {"success": True, "result": _kuna_job_view(job)}


@mcp.tool()
@text_output
def kuna_export_status(job_id: str) -> dict:
    """Report the progress of a kuna export job.

    Args:
        job_id: The id returned by kuna_export_start

    Returns:
        dict: The job record, including the live counters kuna writes while
              it streams
    """
    guard = _kuna_guard()
    if guard:
        return guard

    with _kuna_jobs_lock:
        job = _kuna_jobs.get(job_id)
    if job is None:
        return _kuna_error(
            f"unknown job id '{job_id}'; jobs live in the bridge process that started them"
        )
    return {"success": True, "result": _kuna_job_view(job)}


@mcp.tool()
@text_output
def kuna_export_read(job_id: str | None = None, function: str | None = None,
                     artifact: str = "c", max_bytes: int = 40000,
                     directory: str | None = None) -> dict:
    """Read a function out of a kuna export.

    The export is addressed either by the job that made it, or by its
    directory. The directory may be a path or the 12-character digest the
    export is named after, which is what the kuna://export/ resources use.
    A digest outlives the bridge process that made the export, so an export
    written by the CLI is readable here too.

    Args:
        job_id: The id returned by kuna_export_start
        function: Function name to read. Without it, the exported function
                  names are listed.
        artifact: "c" (recovered C), "asm" (disassembly), "index" (the
                  function index) or "readme" (the export report)
        max_bytes: Maximum bytes of text to return
        directory: The export directory, or its digest. Used when job_id is
                   not given.

    Returns:
        dict: The requested text, or the list of exported functions
    """
    guard = _kuna_guard()
    if guard:
        return guard

    work_dir = None
    binary = None
    status = "unknown"
    if directory:
        try:
            work_dir = _kuna_resolve_export_dir(directory)
        except ValueError as exc:
            return _kuna_error(str(exc), code="KUNA_NO_DIR")
    elif job_id:
        with _kuna_jobs_lock:
            job = _kuna_jobs.get(job_id)
        if job is None:
            return _kuna_error(
                f"unknown job id '{job_id}'; jobs live in the bridge process that "
                f"started them, so address the export by its directory or digest",
                code="KUNA_NO_DIR",
            )
        work_dir = job["dir"]
        binary = job["binary"]
        status = job["status"]
    else:
        return _kuna_error(
            "either job_id or directory is required", code="KUNA_NO_DIR"
        )

    if not work_dir or not os.path.isdir(work_dir):
        return _kuna_error(f"no such export directory: {work_dir}", code="KUNA_NO_DIR")

    if not binary:
        binary = _kuna_export_binary(work_dir)

    records = _kuna_index_records(work_dir)

    if artifact == "readme":
        path = os.path.join(work_dir, "README.md")
        if not os.path.isfile(path):
            return _kuna_error("the export has no README.md", code="KUNA_NO_FILE")
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read(max_bytes if max_bytes else -1)
        except OSError as exc:
            return _kuna_error(
                f"could not read the export README: {exc}", code="KUNA_IO"
            )
        return {"success": True, "result": {"artifact": "readme", "text": text}}

    if not records:
        return _kuna_error(
            f"the export for {binary or work_dir} has no index yet "
            f"(job status: {status})",
            code="KUNA_NO_INDEX",
        )

    if artifact == "index":
        return {
            "success": True,
            "result": {
                "artifact": "index",
                "binary": binary,
                "total": len(records),
                "functions": [
                    {
                        "name": record.get("name"),
                        "addr": record.get("addr"),
                        "size": record.get("size"),
                        "error": record.get("error"),
                    }
                    for record in records
                ],
            },
        }

    if artifact not in ("c", "asm"):
        return _kuna_error(
            "artifact must be one of: c, asm, index, readme", code="KUNA_BAD_ARTIFACT"
        )

    if not function:
        return {
            "success": True,
            "result": {
                "artifact": artifact,
                "binary": binary,
                "total": len(records),
                "functions": [
                    {
                        "name": record.get("name"),
                        "addr": record.get("addr"),
                        "size": record.get("size"),
                        "error": record.get("error"),
                    }
                    for record in records
                ],
            },
        }

    record = _kuna_find_record(records, function)
    if record is None:
        return _kuna_error(
            f"function '{function}' is not in the export index", code="KUNA_NO_FUNCTION"
        )

    if artifact == "c":
        text = _kuna_extract_c(work_dir, record, max_bytes)
    else:
        text = _kuna_extract_asm(work_dir, record.get("name", function), max_bytes)

    if text is None:
        return _kuna_error(
            f"could not read the {artifact} of '{function}' from the export",
            code="KUNA_IO",
        )

    return {
        "success": True,
        "result": {
            "artifact": artifact,
            "function": record.get("name"),
            "addr": record.get("addr"),
            "size": record.get("size"),
            "text": text,
        },
    }


# ================= Kuna resources =================
#
# The export is the durable artifact: the analysis is expensive and the files
# on disk are the cheap way to read it. The job registry is not durable - it
# lives in this process - so the export is also exposed as MCP resources,
# addressed by the digest it is named after. A digest outlives the bridge, so
# an export written by the CLI is readable here too.
#
# The retrieval loop is the RAG loop with exact addressing:
#   1. read kuna://exports                   - which binaries have been exported
#   2. read kuna://export/<digest>/index.jsonl - the function list
#   3. read kuna://export/<digest>/<function>.c - that one function
#
# A function name goes into the URI percent-encoded, because a name may hold
# a slash and the URI may not.

KUNA_RESOURCE_ROOT = "kuna://export"

# The URIs already registered as concrete resources, so a rescan does not
# register the same export twice.
_kuna_registered_resources: set = set()


def _kuna_export_dir_for(digest: str) -> str:
    """The export directory a digest names.

    A digest is 12 hex characters. Anything else could name a path outside
    the work directory, so it is refused rather than resolved.
    """
    if not KUNA_DIGEST_RE.match(str(digest or "")):
        raise ValueError(
            f"'{digest}' is not an export digest; it is 12 hex characters"
        )
    return os.path.join(KUNA_WORK_DIR, digest)


def _kuna_resource_text(directory: str, relative: str) -> str:
    """Read a file out of an export directory."""
    path = os.path.join(directory, relative)
    if not os.path.isfile(path):
        raise ValueError(f"the export has no {relative}")
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _kuna_resource_function(digest: str, function: str, artifact: str) -> str:
    """Read one function's artifact out of an export."""
    directory = _kuna_export_dir_for(digest)
    name = unquote(function)
    records = _kuna_index_records(directory)
    record = _kuna_find_record(records, name)
    if record is None:
        raise ValueError(f"function '{name}' is not in the export index")
    if artifact == "c":
        text = _kuna_extract_c(directory, record, 0)
    else:
        text = _kuna_extract_asm(directory, record.get("name", name), 0)
    if text is None:
        raise ValueError(f"could not read the {artifact} of '{name}' from the export")
    return text


@mcp.resource("kuna://exports", name="kuna-exports", mime_type="application/json")
def kuna_exports_resource() -> str:
    """Every Kuna export on this machine, as a JSON manifest.

    Each entry carries the digest the export is named after, the binary it
    came from, how many functions it holds and whether it is still being
    written. The digest is what the kuna://export/ resources are addressed
    by, and it is the only identifier that survives a restart of the bridge.
    """
    exports = _kuna_list_exports()
    return json.dumps({"count": len(exports), "exports": exports}, indent=2)


@mcp.resource("kuna://export/{digest}/index.jsonl", name="kuna-export-index",
              mime_type="application/x-ndjson")
def kuna_export_index_resource(digest: str) -> str:
    """The function index of one export: one JSON record per line.

    Each record names a function, its address and its size, and points at the
    block of recovered C that belongs to it.
    """
    return _kuna_resource_text(_kuna_export_dir_for(digest), "index.jsonl")


@mcp.resource("kuna://export/{digest}/README.md", name="kuna-export-readme",
              mime_type="text/markdown")
def kuna_export_readme_resource(digest: str) -> str:
    """The report Kuna wrote next to an export."""
    return _kuna_resource_text(_kuna_export_dir_for(digest), "README.md")


@mcp.resource("kuna://export/{digest}/{function}.c", name="kuna-export-c",
              mime_type="text/x-c")
def kuna_export_c_resource(digest: str, function: str) -> str:
    """The recovered C of one function in one export.

    The function name is percent-encoded in the URI.
    """
    return _kuna_resource_function(digest, function, "c")


@mcp.resource("kuna://export/{digest}/{function}.asm", name="kuna-export-asm",
              mime_type="text/plain")
def kuna_export_asm_resource(digest: str, function: str) -> str:
    """The disassembly of one function in one export.

    The function name is percent-encoded in the URI.
    """
    return _kuna_resource_function(digest, function, "asm")


def _kuna_sync_resources() -> None:
    """Register the exports on disk as concrete resources.

    The templates above serve any export by digest, but a client that only
    reads resources/list would not see them. This puts the index and the
    report of every export on disk into that listing.
    """
    for export in _kuna_list_exports():
        digest = export["digest"]
        directory = export["dir"]
        for relative, mime in (("index.jsonl", "application/x-ndjson"),
                               ("README.md", "text/markdown")):
            uri = f"{KUNA_RESOURCE_ROOT}/{digest}/{relative}"
            if uri in _kuna_registered_resources:
                continue
            if not os.path.isfile(os.path.join(directory, relative)):
                continue
            _kuna_registered_resources.add(uri)
            mcp.add_resource(FunctionResource(
                uri=AnyUrl(uri),
                name=f"kuna-export-{digest}-{relative}",
                description=f"The {relative} of the Kuna export {digest}.",
                mime_type=mime,
                fn=(lambda d=directory, r=relative: _kuna_resource_text(d, r)),
            ))


# The exports that already exist on disk are worth showing before the first
# export of this session.
_kuna_sync_resources()


# ================= x64dbg integration =================
# The x64dbg plugin (https://github.com/duty1g/x64dbg-mcp-server) is an MCP
# server that lives inside the debugger: it answers JSON-RPC 2.0 POSTed to "/"
# with a bearer token, and every request stands alone - there is no session
# and no handshake to keep alive.
#
# These tools drive it from the bridge, so an agent gets the static side
# (Ghidra) and the dynamic side (x64dbg) in one place. The two disagree
# about addresses: Ghidra works on the image as it sits in the file, x64dbg on
# the loaded process. The translation between them is what makes the pair
# worth having, and it is what x64dbg_target and x64dbg_breakpoint_at do.
#
# The plugin's own tools are not proxied one by one - eighty of them would
# drown the agent's tool list. The catalogue is exposed instead, and
# x64dbg_call invokes any of them by name.

X64DBG_DEFAULT_PORT = 9094        # the plugin's default for a 64-bit debuggee
X64DBG_X32_PORT = 9095            # and for a 32-bit one
X64DBG_PORT_SCAN = 32             # ports to try when looking for an instance
X64DBG_ENV_HOST = "GHYDRA_X64DBG_HOST"
X64DBG_ENV_PORT = "GHYDRA_X64DBG_PORT"
X64DBG_ENV_TOKEN = "GHYDRA_X64DBG_TOKEN"
# The installation, where the plugin's own mcp_config.json - and with it the
# token - is found. The token is the one thing that cannot be guessed, so
# this is what makes the integration usable without editing a config file.
X64DBG_ENV_PATH = "GHYDRA_X64DBG_PATH"
# The plugin asks the OS for the path of the *process*, so the file lands
# next to x64dbg.exe and not next to the plugin DLL.
X64DBG_PLUGIN_CONFIG_NAME = "mcp_config.json"
X64DBG_PROTOCOL_VERSION = "2024-11-05"

# How many times a connection error is retried. The plugin hangs up after
# every response, and a local TCP connection is reset every now and then on
# Windows - measured at 7% of the connections on this machine, with curl and
# with plain sockets alike, so it is the network stack and not this client.
X64DBG_CONNECT_ATTEMPTS = 3

# How many times a request that is safe to repeat is sent in all. A reset is
# 7% of the connections, so two in a row - what a read-only request has to
# survive - happens about once in every two hundred calls. Three attempts,
# two re-sends, make that rare enough not to be a test flake.
X64DBG_DELIVERED_ATTEMPTS = 3

# How long a connection may take to come up, and how long the server may
# take to answer. The two are separate because they mean different things: a
# closed local port does not refuse straight away on Windows - the SYN hangs
# and is only refused about two seconds later - so a probe must not wait for
# that, while a tool that blocks (WaitForEvent, run) must be allowed to take
# its time.
X64DBG_CONNECT_TIMEOUT = 2.0
X64DBG_READ_TIMEOUT = 30.0
X64DBG_PROBE_CONNECT_TIMEOUT = 0.35
X64DBG_PROBE_READ_TIMEOUT = 2.0

# How many times the ports where the server almost always is - the configured
# one and the two defaults - are probed. The walk asks for one attempt per
# port: a closed port stays closed, and every extra attempt costs the whole
# connect timeout again. The likely ones get more, because the machine
# resets about one loopback connection in fourteen, and one reset must not
# make the bridge say that the debugger is not there.
X64DBG_PROBE_ATTEMPTS = 3

# How long the likely ports are given to answer. A closed port is out at the
# connect stage, so this only bounds a server that accepted the connection
# and went quiet - and a loaded machine can take a couple of seconds to give
# that answer. Writing the debugger off for that would be wrong.
X64DBG_LIKELY_PROBE_READ_TIMEOUT = 5.0

# Which plugin tools may be repeated when the transport fails. The plugin
# marks every tool as read-only or not, and the hint is in its catalogue.
_X64DBG_READ_ONLY: Dict[str, bool] = {}

# The input schema of each plugin tool, from the same catalogue. It says what
# type every parameter is, which is what puts back the types a client
# flattened into text.
_X64DBG_SCHEMAS: Dict[str, dict] = {}

# Where the plugin was found, keyed by the configuration it was found with.
# The plugin does not move while the debugger runs, and the scan that looks
# for it opens ninety connections - so the port is kept and probed once
# before it is used.
_X64DBG_INSTANCE: Dict[str, dict] = {}

# The machine-readable reasons a call can fail. The CLI carries the same list,
# so an agent sees one taxonomy whichever side it drives.
X64DBG_ERROR_CODES = (
    "X64DBG_ERROR",         # the generic fallback
    "X64DBG_DISABLED",      # no token, so no way to talk to the server
    "X64DBG_MISSING",       # nothing answered on the port
    "X64DBG_TIMEOUT",       # the server did not answer in time
    "X64DBG_UNCERTAIN",     # the request was sent but the answer was lost
    "X64DBG_UNAUTHORIZED",  # the bearer token did not match
    "X64DBG_NO_SESSION",    # no debug session in x64dbg
    "X64DBG_NO_TOOL",       # the plugin has no tool with that name
    "X64DBG_BAD_ARGS",      # the tool rejected the arguments
    "X64DBG_NO_MATCH",      # the binary does not match any loaded module
)


def _x64dbg_error(message: str, code: str = "X64DBG_ERROR") -> dict:
    """The error envelope, with a code the agent can branch on."""
    return {"success": False, "error": {"code": code, "message": message}}


def _x64dbg_config() -> dict:
    """Read the "x64dbg" section of ~/.ghydra/config.json.

    Never raises: a missing or malformed config simply means "not configured".
    """
    try:
        # The same file the Kuna integration reads: ~/.ghydra/config.json.
        with open(KUNA_CONFIG_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    section = data.get("x64dbg")
    return section if isinstance(section, dict) else {}


def _x64dbg_plugin_config(install: str) -> dict:
    """The plugin's own settings, from the mcp_config.json next to x64dbg.exe.

    The file sits next to the executable, or in one of the plugin folders;
    which one depends on how x64dbg was unpacked.
    """
    root = os.path.abspath(os.path.expanduser(str(install or "")))
    candidates = [
        os.path.join(root, X64DBG_PLUGIN_CONFIG_NAME),
        os.path.join(root, "x64", X64DBG_PLUGIN_CONFIG_NAME),
        os.path.join(root, "x32", X64DBG_PLUGIN_CONFIG_NAME),
        os.path.join(root, "release", "x64", X64DBG_PLUGIN_CONFIG_NAME),
        os.path.join(root, "release", "x32", X64DBG_PLUGIN_CONFIG_NAME),
        os.path.join(root, "x64", "plugins", X64DBG_PLUGIN_CONFIG_NAME),
        os.path.join(root, "x32", "plugins", X64DBG_PLUGIN_CONFIG_NAME),
        os.path.join(root, "release", "x64", "plugins", X64DBG_PLUGIN_CONFIG_NAME),
        os.path.join(root, "release", "x32", "plugins", X64DBG_PLUGIN_CONFIG_NAME),
        os.path.join(root, "plugins", X64DBG_PLUGIN_CONFIG_NAME),
    ]
    for candidate in candidates:
        try:
            with open(candidate, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            return data
    return {}


def _x64dbg_settings() -> dict:
    """Where the x64dbg MCP server is, and the token to talk to it.

    The configuration file wins over the environment. The token cannot be
    guessed: the plugin writes it to "mcp_config.json" next to x64dbg.exe, so
    pointing at an installed x64dbg with "path" - or GHYDRA_X64DBG_PATH - is
    enough to find it.
    """
    section = _x64dbg_config()
    host = section.get("host") or os.environ.get(X64DBG_ENV_HOST) or "127.0.0.1"
    port = section.get("port") or os.environ.get(X64DBG_ENV_PORT) or X64DBG_DEFAULT_PORT
    token = section.get("token") or os.environ.get(X64DBG_ENV_TOKEN) or ""
    install = section.get("path") or os.environ.get(X64DBG_ENV_PATH) or ""

    plugin = _x64dbg_plugin_config(install) if install else {}
    if not token:
        token = plugin.get("AuthToken") or ""
    # The plugin file fills the blanks and only the blanks: a host or a port
    # that came from the config file or from the environment is a decision
    # the user made, and the plugin file does not get to overrule it.
    if (not section.get("host") and not os.environ.get(X64DBG_ENV_HOST)
            and plugin.get("IpAddress")):
        host = plugin["IpAddress"]
    if (not section.get("port") and not os.environ.get(X64DBG_ENV_PORT)
            and plugin.get("Port")):
        port = plugin["Port"]

    try:
        port = int(port)
    except (TypeError, ValueError):
        port = X64DBG_DEFAULT_PORT

    return {"host": str(host), "port": port, "token": str(token), "path": str(install)}


def _x64dbg_classify(message: str) -> str:
    """The code that matches an error message from the plugin.

    The plugin answers with prose - "Error: No active debug session." - so
    the reason has to be read out of it.
    """
    text = str(message or "").lower()
    if "no active debug session" in text or "tool requires an active" in text:
        return "X64DBG_NO_SESSION"
    if "no such tool" in text or "unknown tool" in text or "not found" in text:
        return "X64DBG_NO_TOOL"
    if "required" in text or "invalid" in text or "missing" in text:
        return "X64DBG_BAD_ARGS"
    return "X64DBG_ERROR"


def _x64dbg_never_sent(exc: BaseException) -> bool:
    """Whether the request was never handed to the server.

    A connection that could not be established is one thing: the request
    never left, so trying again is safe. A connection that died while the
    answer was coming is another - there the server may already have acted
    on the request, and only a request that is safe to repeat may be tried
    again.

    urllib3 names the two cases "NewConnectionError" and "ProtocolError".
    The name is checked instead of the class, so this file does not have to
    depend on urllib3 directly: it comes with requests, but the bridge is a
    standalone script with its own dependency list.
    """
    cause: Optional[BaseException] = exc
    while cause is not None:
        if type(cause).__name__ == "NewConnectionError":
            return True
        cause = cause.__cause__ or cause.__context__
    return False


def _x64dbg_uncertain(reason: str) -> str:
    """The failure when a request was delivered and its answer was lost.

    The local network stack resets a loopback connection every now and then,
    so a request can reach the debugger and still lose its answer on the way
    back. The debugger may then have acted on it - and a request that changes
    the debuggee is never sent twice, because the second one would act on an
    unknown state. The caller has to be told that the state is unknown
    instead of being told that the server is gone.
    """
    return ("the x64dbg MCP server took the request but the answer was lost "
            f"({reason}). The request was not repeated, so the debugger may "
            "already have acted on it.")


def _x64dbg_repeatable(reason: str) -> str:
    """The failure when a request that may be sent again did not get through."""
    return f"{reason}. The request is safe to repeat."


def _x64dbg_post(host: str, port: int, token: str, method: str,
                 params: Optional[dict] = None, timeout: Optional[float] = None,
                 connect_timeout: Optional[float] = None,
                 idempotent: bool = False,
                 connect_attempts: int = X64DBG_CONNECT_ATTEMPTS) -> Any:
    """One JSON-RPC request to the x64dbg MCP server, and its result.

    Raises _X64dbgFailure with a machine-readable code.

    The request does not go through the shared session: the plugin closes the
    connection after every response, and a pooled connection would be reused
    after the server had already hung up on it.

    idempotent says the request may be sent again when the transport fails:
    a handshake, the catalogue, or a tool the plugin marks as read-only. A
    tool that changes the debuggee is never repeated that way, because the
    first attempt may already have reached it.

    connect_attempts is how many times to try when the connection never
    came up. The request was never sent in that case, so trying again is
    safe - but a closed port stays closed, so the port scan asks for one
    attempt only.
    """
    payload: Dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": int(time.time() * 1000) % 1000000,
        "method": method,
    }
    if params is not None:
        payload["params"] = params

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    url = f"http://{host}:{int(port)}/"
    connect_limit = connect_timeout if connect_timeout is not None else X64DBG_CONNECT_TIMEOUT
    read_limit = timeout if timeout is not None else X64DBG_READ_TIMEOUT
    connect_left = max(1, int(connect_attempts))
    delivered_left = X64DBG_DELIVERED_ATTEMPTS if idempotent else 1

    while True:
        try:
            response = requests.post(
                url, json=payload, headers=headers,
                timeout=(connect_limit, read_limit),
            )
            break
        except requests.ConnectTimeout as exc:
            # The connection never came up: the request was never sent.
            connect_left -= 1
            if connect_left > 0:
                continue
            raise _X64dbgFailure(
                f"could not reach the x64dbg MCP server at {url}: {exc}", "X64DBG_MISSING"
            ) from None
        except requests.ReadTimeout as exc:
            # The request was delivered and the answer did not come back.
            # Only a request that is safe to repeat may be tried again.
            delivered_left -= 1
            if delivered_left > 0:
                continue
            reason = f"the x64dbg MCP server did not answer within {read_limit}s"
            if idempotent:
                raise _X64dbgFailure(_x64dbg_repeatable(reason), "X64DBG_TIMEOUT") from None
            raise _X64dbgFailure(_x64dbg_uncertain(reason), "X64DBG_UNCERTAIN") from None
        except requests.Timeout as exc:
            raise _X64dbgFailure(
                f"the x64dbg MCP server did not answer within {read_limit}s",
                "X64DBG_TIMEOUT",
            ) from None
        except requests.ConnectionError as exc:
            if _x64dbg_never_sent(exc):
                # The connection was never established, so the request never
                # left: trying again is safe for any request.
                connect_left -= 1
                if connect_left > 0:
                    continue
                raise _X64dbgFailure(
                    f"could not reach the x64dbg MCP server at {url}: {exc}", "X64DBG_MISSING"
                ) from None
            # The connection died while the answer was coming. The plugin
            # hangs up after every response, and the local network stack
            # resets a connection every now and then, but the server may
            # already have acted on the request - so only a request that is
            # safe to repeat is tried again.
            delivered_left -= 1
            if delivered_left > 0:
                continue
            reason = (f"the connection to {url} died while the answer was coming: {exc}")
            if idempotent:
                raise _X64dbgFailure(_x64dbg_repeatable(reason), "X64DBG_MISSING") from None
            raise _X64dbgFailure(_x64dbg_uncertain(reason), "X64DBG_UNCERTAIN") from None
        except requests.RequestException as exc:
            raise _X64dbgFailure(
                f"could not reach the x64dbg MCP server at {url}: {exc}", "X64DBG_MISSING"
            ) from None

    if response.status_code == 401:
        raise _X64dbgFailure(
            "the x64dbg MCP server rejected the bearer token", "X64DBG_UNAUTHORIZED"
        )
    if response.status_code >= 400:
        raise _X64dbgFailure(
            f"the x64dbg MCP server answered {response.status_code}", "X64DBG_ERROR"
        )

    body = (response.text or "").strip()
    if not body:
        raise _X64dbgFailure(
            "the x64dbg MCP server answered with an empty body", "X64DBG_ERROR"
        )
    try:
        data = json.loads(body)
    except ValueError:
        raise _X64dbgFailure(
            f"the x64dbg MCP server did not answer JSON: {body[:200]}", "X64DBG_ERROR"
        ) from None

    if isinstance(data, dict) and data.get("error"):
        error = data["error"]
        message = error.get("message", "") if isinstance(error, dict) else str(error)
        raise _X64dbgFailure(message or "the call failed", _x64dbg_classify(message))
    if isinstance(data, dict):
        return data.get("result")
    return data


class _X64dbgFailure(Exception):
    """A failure from the x64dbg side, with a machine-readable code."""

    def __init__(self, message: str, code: str = "X64DBG_ERROR") -> None:
        super().__init__(message)
        self.code = code


def _x64dbg_candidate_ports(port: int) -> tuple:
    """The ports to try: the likely ones first, then the walk.

    The walk starts from the configured port as well as from the two
    defaults: the fixed plugin walks up from the port it was told to use, so
    a server on the configured port plus one has to be reachable.
    """
    likely = list(dict.fromkeys([port, X64DBG_DEFAULT_PORT, X64DBG_X32_PORT]))
    bases = tuple(dict.fromkeys((port, X64DBG_DEFAULT_PORT, X64DBG_X32_PORT)))
    others = [
        candidate + offset
        for offset in range(1, X64DBG_PORT_SCAN)
        for candidate in bases
        if (candidate + offset) not in likely
    ]
    return likely, others


def _x64dbg_instance() -> dict:
    """Find an x64dbg MCP server.

    The plugin binds 9094 for a 64-bit debuggee and 9095 for a 32-bit one,
    and the ports around them are tried too. A server that answers 401 is
    still a server: it means the token is wrong, which is worth saying.

    The ports are probed concurrently, and the probe timeout is short. A
    closed local port does not refuse straight away on Windows - it hangs on
    the first SYN and is only refused about two seconds later - so probing
    them one at a time with a long timeout would cost a couple of seconds per
    port. A live instance answers in milliseconds, so a third of a second is
    plenty to tell it from a closed port.
    """
    settings = _x64dbg_settings()
    if not settings["token"]:
        # A token is the one thing that cannot be guessed. Without one there
        # is no way to talk to the server, and probing the ports would only
        # report a missing server or a rejected token - neither of which says
        # what is actually wrong.
        raise _X64dbgFailure(
            "no bearer token for the x64dbg MCP server. Set "
            '"x64dbg": {"token": "..."} in ~/.ghydra/config.json, or point '
            '"x64dbg": {"path": "C:/tools/x64dbg"} - or GHYDRA_X64DBG_PATH - '
            "to read it from the plugin's own mcp_config.json.",
            "X64DBG_DISABLED",
        )

    def _probe(port: int, patient: bool) -> Optional[str]:
        """The port that answered, or None.

        The likely ports are probed with more than one attempt: the machine
        resets about one loopback connection in fourteen, and a single reset
        must not be reported as "the debugger is not running".
        """
        try:
            _x64dbg_post(settings["host"], port, settings["token"], "initialize", {
                "protocolVersion": X64DBG_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "ghydramcp", "version": BRIDGE_VERSION},
            }, timeout=X64DBG_LIKELY_PROBE_READ_TIMEOUT if patient else X64DBG_PROBE_READ_TIMEOUT,
                connect_timeout=X64DBG_PROBE_CONNECT_TIMEOUT, idempotent=True,
                connect_attempts=X64DBG_PROBE_ATTEMPTS if patient else 1)
        except _X64dbgFailure as exc:
            return "unauthorized" if exc.code == "X64DBG_UNAUTHORIZED" else None
        return str(port)

    # The plugin does not move while the debugger runs, so the port it was
    # found on is kept. The scan opens ninety connections, and a machine
    # under load resets one of them in fourteen - so a scan per call is a
    # lot of exposure for an answer that does not change. The port that was
    # found is probed once before it is used, and a port that stops
    # answering sends the scan back out.
    cache_key = f"{settings['host']}:{settings['port']}:{settings['token']}"
    cached = _X64DBG_INSTANCE.get(cache_key)
    if cached:
        answer = _probe(cached["port"], True)
        if answer and answer != "unauthorized":
            return cached
        # The port stopped answering, or the token was refused: the scan
        # says so, and says it properly.
        _X64DBG_INSTANCE.pop(cache_key, None)

    # The configured port and the two defaults are where the server almost
    # always is, so they are probed first, and the wider walk only happens
    # when none of them answered.
    likely, others = _x64dbg_candidate_ports(settings["port"])

    unauthorized = False
    for group, patient in ((likely, True), (others, False)):
        if not group:
            continue
        with ThreadPoolExecutor(max_workers=min(16, len(group))) as pool:
            answers = list(pool.map(lambda port: _probe(port, patient), group))
        for port, answer in zip(group, answers):
            if answer and answer != "unauthorized":
                instance = {
                    "host": settings["host"], "port": port, "token": settings["token"],
                    "path": settings["path"], "unauthorized": False,
                }
                _X64DBG_INSTANCE[cache_key] = instance
                return instance
        if any(answer == "unauthorized" for answer in answers):
            unauthorized = True
            break

    if unauthorized:
        raise _X64dbgFailure(
            "an x64dbg MCP server answered but rejected the bearer token; set "
            '"x64dbg": {"token": ...} in ~/.ghydra/config.json, or point '
            '"x64dbg": {"path": ...} at the x64dbg installation',
            "X64DBG_UNAUTHORIZED",
        )
    raise _X64dbgFailure(
        "no x64dbg MCP server answered on the ports around 9094; is x64dbg running "
        "with the plugin loaded?",
        "X64DBG_MISSING",
    )


def _x64dbg_is_read_only(instance: dict, name: str) -> bool:
    """Whether the plugin marks a tool as read-only.

    The catalogue carries the hint, and it is fetched once and kept: the tool
    set does not change while the debugger runs.
    """
    key = f"{instance['host']}:{instance['port']}:{name}"
    if key not in _X64DBG_READ_ONLY:
        try:
            result = _x64dbg_post(
                instance["host"], instance["port"], instance["token"], "tools/list",
                timeout=X64DBG_READ_TIMEOUT, idempotent=True,
            )
        except _X64dbgFailure:
            return False
        tools = result.get("tools") if isinstance(result, dict) else None
        for tool in tools or []:
            if not isinstance(tool, dict):
                continue
            annotations = tool.get("annotations") or {}
            tool_key = f"{instance['host']}:{instance['port']}:{tool.get('name')}"
            _X64DBG_READ_ONLY[tool_key] = bool(annotations.get("readOnlyHint"))
            schema = tool.get("inputSchema")
            _X64DBG_SCHEMAS[tool_key] = schema if isinstance(schema, dict) else {}
    return _X64DBG_READ_ONLY.get(key, False)


def _restore_schema_types(schema: Optional[dict], arguments: dict) -> dict:
    """Restore JSON parameter types that MCP stdio/CLI clients flattened into text."""
    properties = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(properties, dict) or not arguments:
        return arguments
    restored = dict(arguments)
    for field, value in arguments.items():
        if not isinstance(value, str):
            continue
        declared = properties.get(field)
        if not isinstance(declared, dict):
            continue
        kind = declared.get("type")
        if not kind:
            for branch in declared.get("anyOf") or declared.get("oneOf") or ():
                if isinstance(branch, dict) and branch.get("type") and branch.get("type") != "null":
                    kind = branch.get("type")
                    break
        if kind == "integer":
            try:
                restored[field] = int(value, 0)
            except ValueError:
                pass
        elif kind == "number":
            try:
                restored[field] = float(value)
            except ValueError:
                pass
        elif kind == "boolean":
            if value.lower() in ("true", "false"):
                restored[field] = value.lower() == "true"
        elif kind in ("array", "object"):
            try:
                parsed = json.loads(value)
            except ValueError:
                continue
            if kind == "array" and isinstance(parsed, list):
                restored[field] = parsed
            elif kind == "object" and isinstance(parsed, dict):
                restored[field] = parsed
    return restored


def _x64dbg_restore_types(instance: dict, name: str, arguments: dict) -> dict:
    """Put back the types a client flattened into text."""
    key = f"{instance['host']}:{instance['port']}:{name}"
    return _restore_schema_types(_X64DBG_SCHEMAS.get(key), arguments)


def _x64dbg_call_tool(instance: dict, name: str, arguments: Optional[dict] = None,
                      timeout: Optional[float] = None) -> str:
    """Call one plugin tool and return its text.

    A read-only tool may be called again when the transport fails; a tool
    that changes the debuggee may not, because the first attempt may already
    have reached it.
    """
    # The catalogue is read first: it carries the read-only hint and the
    # input schema, and the schema is what says what type a parameter is.
    read_only = _x64dbg_is_read_only(instance, name)
    payload = {
        "name": name,
        "arguments": _x64dbg_restore_types(instance, name, arguments or {}),
    }
    result = _x64dbg_post(
        instance["host"], instance["port"], instance["token"], "tools/call",
        payload, timeout=timeout, idempotent=read_only,
    )
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            parts = [
                str(item.get("text", ""))
                for item in content
                if isinstance(item, dict) and item.get("type") == "text"
            ]
            if parts:
                return "\n".join(parts)
        if result.get("isError"):
            raise _X64dbgFailure("the tool reported an error", "X64DBG_ERROR")
        if "text" in result:
            return str(result["text"])
    return ""


def _x64dbg_normalize_path(path: str) -> str:
    """A path that the two sides can be compared on.

    The x64dbg side reports the module path with the Win32 extended-length
    prefix and in its own case; Ghidra reports the executable path as the
    file system gave it.
    """
    text = str(path or "").strip().strip('"')
    if text.startswith("\\\\?\\"):
        text = text[4:]
    if not text:
        return ""
    try:
        return os.path.normcase(os.path.abspath(text))
    except (OSError, ValueError):
        return os.path.normcase(text)


def _x64dbg_parse_modules(text: str) -> List[dict]:
    """The modules out of the ListModules text.

    The tool answers one module per line, "0xBASE | 0xSIZE | PATH".
    """
    modules: List[dict] = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) < 3:
            continue
        try:
            base = int(parts[0], 16)
            size = int(parts[1], 16)
        except ValueError:
            continue
        modules.append({"base": base, "size": size, "path": "|".join(parts[2:]).strip()})
    return modules


def _x64dbg_path_name(path: str) -> str:
    """The file name of a path, on any platform.

    os.path.basename only knows the separators of the machine it runs on, so
    on POSIX it takes the whole "C:\\dir\\cmd.exe" as the name and the by-name
    module match silently fails. The two sides of this integration always
    speak Windows paths, so both separators are separators here.
    """
    text = str(path or "").strip().strip('"')
    if text.startswith("\\\\?\\"):
        text = text[4:]
    return text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _x64dbg_find_module(modules: List[dict], binary_path: str) -> Optional[dict]:
    """The module that is the given binary.

    The paths are compared first as full paths and then by file name: the two
    sides can disagree about the directory - a copy, a symlink, a different
    drive letter - but not about the file.
    """
    wanted = _x64dbg_normalize_path(binary_path)
    if not wanted:
        return None
    for module in modules:
        if _x64dbg_normalize_path(module.get("path", "")) == wanted:
            return module
    wanted_name = _x64dbg_path_name(wanted).lower()
    for module in modules:
        candidate = _x64dbg_normalize_path(module.get("path", ""))
        if candidate and _x64dbg_path_name(candidate).lower() == wanted_name:
            return module
    return None


def _x64dbg_parse_int(value: Any) -> Optional[int]:
    """An address, however it was written: "0x140001000", "140001000" or 0."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text, 16) if all(char in "0123456789abcdefABCDEF" for char in text) \
            else int(text, 10)
    except ValueError:
        return None


def _x64dbg_program_info(port: int) -> dict:
    """The Ghidra program's image base and executable path."""
    response = safe_get(port, "/program")
    if not response.get("success", False):
        error = response.get("error") or {}
        raise _X64dbgFailure(
            error.get("message", "the Ghidra instance did not answer /program"),
            "X64DBG_ERROR",
        )
    result = response.get("result") or {}
    return {
        "path": result.get("path") or result.get("executable") or "",
        "image_base": _x64dbg_parse_int(result.get("imageBase", result.get("image_base"))),
        "name": result.get("name") or "",
    }


def _x64dbg_target_descriptor(port: int | None = None) -> dict:
    """Correlate the Ghidra program with the x64dbg session.

    The two sides disagree about addresses by a constant, and this is what
    works out that constant: the image base Ghidra loads the file at, and the
    base the loader gave the module in the process.
    """
    ghidra_port = _get_instance_port(port)
    program = _x64dbg_program_info(ghidra_port)
    instance = _x64dbg_instance()
    text = _x64dbg_call_tool(instance, "ListModules")
    modules = _x64dbg_parse_modules(text)

    binary_path = program.get("path") or ""
    module = _x64dbg_find_module(modules, binary_path)
    if module is None:
        raise _X64dbgFailure(
            f"no loaded module matches the binary Ghidra has open ({binary_path or 'unknown'}); "
            f"the loaded modules are: " + ", ".join(item["path"] for item in modules),
            "X64DBG_NO_MATCH",
        )

    image_base = program.get("image_base")
    if image_base is None:
        raise _X64dbgFailure(
            "the Ghidra instance did not report an image base for this program",
            "X64DBG_ERROR",
        )

    module_base = module["base"]
    return {
        "ghidra_port": ghidra_port,
        "binary": binary_path,
        "image_base": image_base,
        "module_base": module_base,
        "module_size": module.get("size"),
        "module_path": module.get("path"),
        "delta": module_base - image_base,
        "x64dbg_host": instance["host"],
        "x64dbg_port": instance["port"],
    }


@mcp.tool()
@text_output
def x64dbg_status() -> dict:
    """Whether the x64dbg MCP server is reachable, and what it is doing.

    The x64dbg plugin is an MCP server that lives inside the debugger. It
    answers on 127.0.0.1:9094 for a 64-bit debuggee and :9095 for a 32-bit
    one, and it wants a bearer token. Point at it with "x64dbg": {"port": ...,
    "token": ...} in ~/.ghydra/config.json, or with "path" - or
    GHYDRA_X64DBG_PATH - pointing at the x64dbg installation, and the token is
    read from the plugin's own mcp_config.json.

    Returns:
        dict: Whether the server answered, where it is, how many tools it
              has and the modules it has loaded
    """
    try:
        instance = _x64dbg_instance()
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)

    try:
        tools = _x64dbg_post(
            instance["host"], instance["port"], instance["token"], "tools/list",
            timeout=X64DBG_READ_TIMEOUT, idempotent=True,
        )
        tool_list = tools.get("tools") if isinstance(tools, dict) else None
        tool_list = tool_list if isinstance(tool_list, list) else []
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)

    modules: List[dict] = []
    debug_state = None
    try:
        text = _x64dbg_call_tool(instance, "ListModules")
        modules = _x64dbg_parse_modules(text)
    except _X64dbgFailure:
        modules = []
    try:
        debug_state = _x64dbg_call_tool(instance, "GetDebugState").strip()
    except _X64dbgFailure:
        debug_state = None

    return {
        "success": True,
        "result": {
            "reachable": True,
            "host": instance["host"],
            "port": instance["port"],
            "tools": len(tool_list),
            "modules": modules,
            "debug_state": debug_state,
        },
    }


@mcp.tool()
@text_output
def x64dbg_tools() -> dict:
    """The x64dbg plugin's tool catalogue, with the schema of each tool.

    The plugin carries eighty tools. They are not exposed one by one here -
    that would drown the agent's tool list - so the catalogue is exposed
    instead, and x64dbg_call invokes any of them by name.

    Returns:
        dict: The tools: name, description and input schema
    """
    try:
        instance = _x64dbg_instance()
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)

    try:
        result = _x64dbg_post(
            instance["host"], instance["port"], instance["token"], "tools/list",
            timeout=X64DBG_READ_TIMEOUT, idempotent=True,
        )
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)

    tools = result.get("tools") if isinstance(result, dict) else None
    tools = tools if isinstance(tools, list) else []
    return {
        "success": True,
        "result": {
            "count": len(tools),
            "tools": [
                {
                    "name": tool.get("name"),
                    "description": tool.get("description"),
                    "input_schema": tool.get("inputSchema"),
                    "read_only": bool(
                        (tool.get("annotations") or {}).get("readOnlyHint")),
                }
                for tool in tools if isinstance(tool, dict)
            ],
        },
    }


def _x64dbg_arguments_text(value: Any) -> Any:
    """Take the plugin's arguments as one piece of text.

    A client that re-encodes the container the protocol uses for a tool's
    parameters flattens what is nested in it, and every value of a nested
    object arrives as a string - measured on this desktop, where an integer
    count arrived as "3" and the plugin, ignoring what it could not read,
    did something else instead of failing.

    The text is the form nothing gets in the way of, so it is the form the
    schema asks for. An object is still accepted, for the clients that
    deliver one, and its types are restored from the plugin's own schema.
    """
    if isinstance(value, dict):
        return json.dumps(value)
    return value


# The arguments of a plugin tool, as JSON text. The schema says string on
# purpose: a client that hands over a nested object flattens it.
X64dbgArguments = Annotated[str, BeforeValidator(_x64dbg_arguments_text)]


def _x64dbg_parse_arguments(value: Any) -> dict:
    """The plugin's arguments, from their JSON text or from an object.

    Some MCP clients re-encode the container the protocol uses for a tool's
    parameters, and a nested object does not always survive that. The text
    is parsed here, so the caller may pass either and the bridge does not
    rely on the client to get it right.
    """
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    text = str(value).strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except ValueError:
        raise _X64dbgFailure(
            "the arguments are not JSON", "X64DBG_BAD_ARGS") from None
    if not isinstance(parsed, dict):
        raise _X64dbgFailure(
            "the arguments are not a JSON object", "X64DBG_BAD_ARGS") from None
    return parsed


@mcp.tool()
@text_output
def x64dbg_call(tool: str, tool_arguments: X64dbgArguments | None = None,
                timeout: int | None = None) -> dict:
    """Call one of the x64dbg plugin's tools by name.

    The name and the arguments are the ones x64dbg_tools reports. Every
    response carries a "[state]" line and any debugger events that fired
    since the last call, so read them.

    A tool the plugin marks as read-only may be called again when the
    transport fails; one that changes the debuggee is never repeated, because
    the first attempt may already have reached it.

    Send the arguments as one piece of JSON text - '{"target": "0x140001234"}' -
    rather than as a nested object. A client that re-encodes the container
    the protocol uses for a tool's parameters flattens what is nested in it:
    every value of the object arrives as a string, and the plugin ignores a
    parameter it cannot read and does something else instead of failing.
    Measured here - an integer count arrived as "3" and the call came back
    with the default count. The text is parsed here. An object is still
    accepted, and its types are restored from the plugin's own schema.

    The parameter is not called "arguments" for a reason of its own: that is
    the name of the container the protocol itself uses for a tool's
    parameters, and the two get confused easily.

    Args:
        tool: The plugin tool to call, for example "SetBreakpoint"
        tool_arguments: The arguments for that tool, as JSON text
        timeout: How long to wait, in seconds (30 by default). The tools that
            block - run, WaitForEvent, WaitForPause - need more than that.

    Returns:
        dict: The tool's text
    """
    if not tool:
        return _x64dbg_error("tool is required", code="X64DBG_BAD_ARGS")
    try:
        instance = _x64dbg_instance()
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)
    try:
        text = _x64dbg_call_tool(
            instance, tool, _x64dbg_parse_arguments(tool_arguments),
            timeout=float(timeout) if timeout else None,
        )
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)
    return {"success": True, "result": {"tool": tool, "text": text}}


@mcp.tool()
@text_output
def x64dbg_target(port: int | None = None) -> dict:
    """Correlate the Ghidra program with the x64dbg session.

    Ghidra works on the image as it sits in the file, at the image base.
    x64dbg works on the live process, where the loader put the module
    somewhere else. The two differ by a constant, and this is what works it
    out: the image base of the program Ghidra has open, and the base of the
    module x64dbg has loaded.

    The result carries both bases and the delta between them, so a static
    address can be turned into a runtime one and back.

    Args:
        port: The Ghidra instance (the current one by default)

    Returns:
        dict: The image base, the module base, the delta and the binary
    """
    try:
        descriptor = _x64dbg_target_descriptor(port)
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)
    except ValueError as exc:
        return _x64dbg_error(str(exc), code="X64DBG_ERROR")
    return {"success": True, "result": descriptor}


@mcp.tool()
@text_output
def x64dbg_breakpoint_at(address: str, port: int | None = None) -> dict:
    """Set a breakpoint on a Ghidra address.

    The address is the static one - the one Ghidra shows, the one static
    analysis just found - and it is translated into the runtime address
    before the breakpoint is set. This is the step that turns a function
    recovered by decompilation into a place the debugger actually stops.

    Args:
        address: The static address, as Ghidra shows it ("0x140001234")
        port: The Ghidra instance (the current one by default)

    Returns:
        dict: The static and the runtime address, and what the plugin said
    """
    static_address = _x64dbg_parse_int(address)
    if static_address is None:
        return _x64dbg_error(
            f"'{address}' is not an address", code="X64DBG_BAD_ARGS"
        )
    try:
        descriptor = _x64dbg_target_descriptor(port)
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)
    except ValueError as exc:
        return _x64dbg_error(str(exc), code="X64DBG_ERROR")

    runtime = static_address - descriptor["image_base"] + descriptor["module_base"]
    try:
        # The descriptor already found the server; looking for it again
        # would probe the ports a second time. The token comes from the
        # settings, not from the descriptor: the descriptor is returned to
        # the agent as it is.
        settings = _x64dbg_settings()
        instance = {
            "host": descriptor["x64dbg_host"], "port": descriptor["x64dbg_port"],
            "token": settings["token"], "path": settings["path"],
        }
        text = _x64dbg_call_tool(instance, "SetBreakpoint", {"target": hex(runtime)})
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)

    return {
        "success": True,
        "result": {
            "static_address": hex(static_address),
            "runtime_address": hex(runtime),
            "image_base": hex(descriptor["image_base"]),
            "module_base": hex(descriptor["module_base"]),
            "binary": descriptor["binary"],
            "text": text,
        },
    }


@mcp.tool()
@text_output
def x64dbg_go_to(address: str, port: int | None = None) -> dict:
    """Move the instruction pointer to a Ghidra address.

    The address is translated from the static one into the runtime one, the
    same way x64dbg_breakpoint_at does it. The debuggee has to be paused: a
    running target has no instruction pointer to move.

    Args:
        address: The static address, as Ghidra shows it ("0x140001234")
        port: The Ghidra instance (the current one by default)

    Returns:
        dict: The static and the runtime address, and what the plugin said
    """
    static_address = _x64dbg_parse_int(address)
    if static_address is None:
        return _x64dbg_error(
            f"'{address}' is not an address", code="X64DBG_BAD_ARGS"
        )
    try:
        descriptor = _x64dbg_target_descriptor(port)
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)
    except ValueError as exc:
        return _x64dbg_error(str(exc), code="X64DBG_ERROR")

    runtime = static_address - descriptor["image_base"] + descriptor["module_base"]
    try:
        # The descriptor already found the server; looking for it again
        # would probe the ports a second time. The token comes from the
        # settings, not from the descriptor: the descriptor is returned to
        # the agent as it is.
        settings = _x64dbg_settings()
        instance = {
            "host": descriptor["x64dbg_host"], "port": descriptor["x64dbg_port"],
            "token": settings["token"], "path": settings["path"],
        }
        # "cip" is the x64dbg name for the instruction pointer, in a 64-bit
        # debuggee and in a 32-bit one alike; the plugin turns it into
        # "mov cip, <address>".
        text = _x64dbg_call_tool(
            instance, "SetRegister",
            {"register": "cip", "value": hex(runtime)},
        )
    except _X64dbgFailure as exc:
        return _x64dbg_error(str(exc), code=exc.code)

    return {
        "success": True,
        "result": {
            "static_address": hex(static_address),
            "runtime_address": hex(runtime),
            "binary": descriptor["binary"],
            "text": text,
        },
    }


# ================= IDA Pro (local MCP) =================

_IDA_DEFAULT_HOST = "127.0.0.1"
_IDA_DEFAULT_PORT = 13337
_IDA_READ_TIMEOUT = 30.0
_IDA_READ_ONLY_TOOLS = frozenset({
    "server_health", "survey_binary", "lookup_funcs", "func_query",
    "list_funcs", "list_globals", "entity_query", "imports", "imports_query", "find_regex",
    "search_text", "decompile", "disasm", "xrefs_to", "xref_query",
    "callees", "callers", "read_bytes", "read_int", "read_string",
    "analyze_funcs", "basic_blocks", "stack_frame", "int_convert",
})
_IDA_UNSAFE_TOOLS = frozenset({
    "py_eval", "py_exec_file", "diff_before_after", "dbg_regs", "dbg_callstack",
    "dbg_list_bps", "dbg_start", "dbg_exit", "dbg_continue", "dbg_step_into",
    "dbg_step_over", "dbg_run_to", "dbg_add_bp", "dbg_delete_bp", "dbg_enable_bp",
    "dbg_read", "dbg_write",
})
_IDA_MUTATING_TOOLS = frozenset({
    "rename", "set_comments", "set_type", "declare_type", "define_func", "define_code",
    "undefine", "patch", "patch_asm", "set_stack_var_type", "set_lvar_type",
    "rename_stack_frame_variable", "rename_lvar", "delete_stack_frame_variable",
    "set_global_type", "set_struct_member_type", "set_function_prototype",
    "set_bookmark", "delete_bookmark",
})
_IDA_FATAL_TRANSPORT_CODES = frozenset({
    "IDA_MISSING", "IDA_REMOTE_REFUSED", "IDA_UNSAFE_REFUSED", "IDA_UNCERTAIN",
})

IdaArguments = Annotated[str, BeforeValidator(_x64dbg_arguments_text)]

_IDA_ORIG_REQUESTS_POST = requests.post
_IDA_ORIG_REQUESTS_GET = requests.get
_IDA_NO_ENV_LOCAL = threading.local()


def _ida_no_env_session() -> requests.Session:
    """Thread-local requests Session ignoring proxy/netrc env vars for loopback calls."""
    sess = getattr(_IDA_NO_ENV_LOCAL, "session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = False
        _IDA_NO_ENV_LOCAL.session = sess
    return sess


def _ida_norm_addr(raw: Any) -> str:
    """Normalize string or non-negative integer IDA address fields."""
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        return hex(raw) if raw >= 0 else ""
    return str(raw).strip()


def _ida_format_spaced_addr(ea: int, base_space: Optional[str]) -> str:
    if base_space and base_space.lower() != "ram":
        return f"{base_space}:{ea:x}"
    return hex(ea)


def _ida_safe_lexical_export_entry(dest: str, rel: Any) -> Optional[str]:
    """Return a path lexically confined under *dest* (with existing parents resolved inside *dest*)."""
    rel_str = str(rel or "").strip()
    if (
        not rel_str
        or os.path.isabs(rel_str)
        or rel_str.startswith(("/", "\\"))
        or (len(rel_str) >= 2 and rel_str[1] == ":" and rel_str[0].isalpha())
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in rel_str)
    ):
        return None
    norm_parts = [p for p in rel_str.replace("\\", "/").split("/") if p]
    if not norm_parts or any(p in (".", "..") for p in norm_parts):
        return None
    try:
        root_real = os.path.realpath(dest)
        parent = os.path.join(dest, *norm_parts[:-1]) if len(norm_parts) > 1 else dest
        parent_real = os.path.realpath(parent)
        if parent_real != root_real and not parent_real.startswith(root_real + os.sep):
            return None
    except OSError:
        return None
    return os.path.join(dest, *norm_parts)


def _ida_is_contained_export_file(dest: str, rel: Any) -> bool:
    """True when *rel* names a regular, non-symlink file strictly inside *dest*."""
    cand = _ida_safe_lexical_export_entry(dest, rel)
    if cand is None or os.path.islink(cand):
        return False
    root_real = os.path.realpath(dest)
    cur = dest
    for part in str(rel).strip().replace("\\", "/").split("/"):
        if not part:
            continue
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return False
    try:
        target_real = os.path.realpath(cand)
    except OSError:
        return False
    return target_real.startswith(root_real + os.sep) and os.path.isfile(target_real)


class _IdaFailure(Exception):
    """Typed failure inside the standalone IDA bridge client."""

    def __init__(self, message: str, code: str = "IDA_ERROR") -> None:
        super().__init__(message)
        self.code = code


def _ida_error(message: str, code: str = "IDA_ERROR") -> dict:
    return {"success": False, "error": {"code": code, "message": message}}


def _ida_connectable_host(host: Optional[str]) -> str:
    cleaned = str(host or "").strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned or cleaned == "0.0.0.0":
        return "127.0.0.1"
    if cleaned in ("::", "::0"):
        return "::1"
    return cleaned


def _ida_is_loopback(host: Optional[str]) -> bool:
    raw = str(host or "").strip()
    if not raw:
        return False
    candidate = _ida_connectable_host(raw).lower()
    if candidate in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def _ida_validate_url(url: str, *, allow_remote: bool = False, allow_unsafe: bool = False) -> str:
    raw = str(url or "").strip()
    if not raw:
        raise _IdaFailure("Empty IDA MCP URL.", "IDA_MISSING")
    if "\\" in raw or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw):
        raise _IdaFailure(
            f"Invalid IDA URL {url!r}: contains disallowed whitespace, control characters, or backslash.",
            "IDA_ERROR",
        )
    if "://" not in raw:
        raw = f"http://{raw}"
    try:
        parsed = urlparse(raw)
        parsed_port = parsed.port
    except ValueError as exc:
        raise _IdaFailure(f"Invalid IDA URL {url!r}: {exc}", "IDA_ERROR") from exc
    if parsed.scheme not in ("http", "https"):
        raise _IdaFailure(f"Unsupported IDA URL scheme {parsed.scheme!r}.", "IDA_ERROR")
    if parsed.username is not None or parsed.password is not None:
        raise _IdaFailure(f"Invalid IDA URL {url!r}: URL userinfo credentials are not permitted.", "IDA_ERROR")
    hostname = parsed.hostname or ""
    if not hostname:
        raise _IdaFailure(f"IDA URL {url!r} has no hostname.", "IDA_ERROR")
    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        raise _IdaFailure(f"Invalid port {parsed_port} in IDA URL {url!r}; expected 1-65535.", "IDA_ERROR")
    if not allow_remote and not _ida_is_loopback(hostname):
        raise _IdaFailure(
            f"Refusing non-loopback IDA host {hostname!r} without allow_remote.",
            "IDA_REMOTE_REFUSED",
        )
    conn_host = _ida_connectable_host(hostname)
    authority_host = f"[{conn_host}]" if ":" in conn_host else conn_host
    netloc = f"{authority_host}:{parsed_port}" if parsed_port is not None else authority_host
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    ext_values = [v for k, v in pairs if k.lower() == "ext"]
    has_unsafe = any(
        "unsafe" in [tok.strip().lower() for tok in v.split(",")]
        for v in ext_values
    )
    if has_unsafe and not allow_unsafe:
        raise _IdaFailure(
            "Refusing ?ext=unsafe on IDA MCP URL because allow_unsafe is disabled.",
            "IDA_UNSAFE_REFUSED",
        )
    path = parsed.path or "/mcp"
    if path == "/":
        path = "/mcp"
    elif not path.endswith("/mcp"):
        path = path.rstrip("/") + "/mcp"
    if allow_unsafe and not has_unsafe:
        tokens = [
            tok.strip()
            for v in ext_values
            for tok in v.split(",")
            if tok.strip()
        ]
        if "unsafe" not in [t.lower() for t in tokens]:
            tokens.append("unsafe")
        pairs = [(k, v) for k, v in pairs if k.lower() != "ext"] + [("ext", ",".join(tokens))]
        query = urlencode(pairs)
    else:
        query = parsed.query
    return urlunparse((parsed.scheme, netloc, path, "", query, ""))


def _ida_config_raw_section() -> dict:
    try:
        with open(KUNA_CONFIG_FILE, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, ValueError):
        raw = {}
    return raw.get("ida") if isinstance(raw, dict) and isinstance(raw.get("ida"), dict) else {}


def _ida_raw_port_for_validation(section: Optional[dict] = None):
    """The raw port from the source that wins _ida_settings precedence (config over env)."""
    settings = dict(section or {})
    cfg_raw = settings.get("port")
    env_raw = os.environ.get("GHYDRA_IDA_PORT")

    def _to_int(raw):
        if isinstance(raw, bool):
            return 0
        try:
            return int(raw) if raw not in (None, "") else 0
        except (TypeError, ValueError):
            return 0

    has_cfg_raw = isinstance(cfg_raw, bool) or (
        cfg_raw not in (None, "") and not (isinstance(cfg_raw, int) and cfg_raw == 0)
    )
    if _to_int(cfg_raw):
        return cfg_raw
    if _to_int(env_raw):
        return env_raw.strip() if isinstance(env_raw, str) else env_raw
    if has_cfg_raw:
        return cfg_raw
    if env_raw is not None and str(env_raw).strip() != "":
        return env_raw.strip() if isinstance(env_raw, str) else env_raw
    return None


def _ida_validate_raw_port(raw_port) -> int:
    """Parse a raw configured port; 0 means unset, invalid values raise _IdaFailure."""
    if isinstance(raw_port, bool):
        raise _IdaFailure(f"Invalid IDA port {raw_port!r}.", "IDA_ERROR")
    if raw_port in (None, "") or (raw_port == 0 and not isinstance(raw_port, str)):
        return 0
    try:
        port_num = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise _IdaFailure(f"Invalid IDA port {raw_port!r}.", "IDA_ERROR") from exc
    if not (1 <= port_num <= 65535):
        raise _IdaFailure(f"Invalid IDA port {port_num}; expected 1-65535.", "IDA_ERROR")
    return port_num


def _ida_settings() -> dict:
    section = _ida_config_raw_section()

    if "enabled" in section and section["enabled"] is not None:
        enabled = _kuna_truthy(section["enabled"])
    elif os.environ.get("GHYDRA_IDA") is not None:
        enabled = _kuna_truthy(os.environ.get("GHYDRA_IDA"))
    else:
        enabled = False

    cfg_host = str(section.get("host") or "").strip()
    env_host = str(os.environ.get("GHYDRA_IDA_HOST") or "").strip()
    host = cfg_host or env_host or _IDA_DEFAULT_HOST
    cfg_raw_port = section.get("port")
    if isinstance(cfg_raw_port, bool):
        cfg_port = 0
    else:
        try:
            cfg_port = int(cfg_raw_port) if cfg_raw_port not in (None, "") else 0
        except (TypeError, ValueError):
            cfg_port = 0
    env_raw_port = os.environ.get("GHYDRA_IDA_PORT")
    try:
        env_port = int(env_raw_port) if env_raw_port else 0
    except (TypeError, ValueError):
        env_port = 0
    port = cfg_port if cfg_port else env_port
    cfg_url = str(section.get("url") or "").strip()
    has_cfg_port = isinstance(cfg_raw_port, bool) or (
        cfg_raw_port not in (None, "")
        and not (isinstance(cfg_raw_port, int) and cfg_raw_port == 0)
    )
    has_cfg_endpoint = (
        bool(cfg_host)
        or has_cfg_port
        or bool(cfg_url)
    )
    env_url = "" if has_cfg_endpoint else str(os.environ.get("GHYDRA_IDA_URL") or "").strip()
    url = cfg_url or env_url

    allow_remote = (
        _kuna_truthy(section["allow_remote"])
        if section.get("allow_remote") is not None
        else _kuna_truthy(os.environ.get("GHYDRA_IDA_ALLOW_REMOTE", ""))
    )
    allow_unsafe = (
        _kuna_truthy(section["allow_unsafe"])
        if section.get("allow_unsafe") is not None
        else _kuna_truthy(os.environ.get("GHYDRA_IDA_ALLOW_UNSAFE", ""))
    )
    return {
        "enabled": enabled,
        "host": host,
        "port": port,
        "url": url,
        "allow_remote": allow_remote,
        "allow_unsafe": allow_unsafe,
    }


def _ida_instances_dir() -> str:
    override = os.environ.get("GHYDRA_IDA_INSTANCES_DIR", "").strip()
    if override:
        return os.path.expanduser(override)
    if os.name == "nt":
        appdata = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Roaming")
        return os.path.join(appdata, "Hex-Rays", "IDA Pro", "mcp", "instances")
    return os.path.join(os.path.expanduser("~"), ".idapro", "mcp", "instances")


def _ida_classify(message: str) -> str:
    text = str(message or "").lower()
    if "busy" in text and ("tool" in text or "main" in text or "pump" in text):
        return "IDA_BUSY"
    if "hex-rays" in text or "hexrays" in text or "decompiler is not available" in text or "init_hexrays" in text:
        return "IDA_NO_HEXRAYS"
    if "locked" in text and ("idb" in text or "i64" in text or "database" in text or "lock" in text):
        return "IDA_IDB_LOCKED"
    if "?ext=unsafe" in text or "unsafe extension" in text or ("unsafe" in text and "not allowed" in text):
        return "IDA_UNSAFE_REFUSED"
    if "not found" in text or "not mapped" in text or "not a function" in text or "no function" in text or "failed to resolve" in text:
        return "IDA_NOT_FOUND"
    return "IDA_ERROR"


_IDA_SCHEMAS: Dict[str, Dict[str, dict]] = {}
_IDA_READ_ONLY_CACHE: Dict[str, Dict[str, bool]] = {}
_IDA_SCHEMAS_LOCK = Lock()
_IDA_POST_SEQ = 0


def _ida_post(endpoint: str, method: str, params: Optional[dict] = None,
              timeout: float = _IDA_READ_TIMEOUT, read_only: bool = True):
    global _IDA_POST_SEQ
    if isinstance(timeout, bool):
        raise _IdaFailure(f"Invalid IDA timeout {timeout!r}.", "IDA_ERROR")
    try:
        read_t = float(timeout)
    except (TypeError, ValueError) as exc:
        raise _IdaFailure(f"Invalid IDA timeout {timeout!r}: {exc}", "IDA_ERROR") from exc
    if not math.isfinite(read_t) or read_t <= 0:
        raise _IdaFailure(f"Invalid IDA timeout {timeout!r}; expected finite > 0.", "IDA_ERROR")

    with _IDA_SCHEMAS_LOCK:
        _IDA_POST_SEQ += 1
        req_id = _IDA_POST_SEQ

    body: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params

    req_kwargs: Dict[str, Any] = {
        "json": body,
        "headers": {"Content-Type": "application/json", "Accept": "application/json"},
        "timeout": (min(5.0, read_t), read_t),
        "allow_redirects": False,
    }
    try:
        ep_host = urlparse(endpoint).hostname
    except ValueError:
        ep_host = ""
    ep_is_loopback = _ida_is_loopback(ep_host)
    if ep_is_loopback:
        # "all" must be cleared too: requests otherwise merges ALL_PROXY /
        # all_proxy from the environment and sends the RPC body to it.
        req_kwargs["proxies"] = {"http": None, "https": None, "all": None}
    post_fn = (
        _ida_no_env_session().post
        if ep_is_loopback and requests.post is _IDA_ORIG_REQUESTS_POST
        else requests.post
    )

    attempts = 2
    for attempt in range(attempts):
        try:
            response = post_fn(endpoint, **req_kwargs)
        except requests.exceptions.Timeout as exc:
            if attempt + 1 < attempts and read_only:
                continue
            raise _IdaFailure(f"IDA MCP request {method!r} timed out ({exc}).", "IDA_TIMEOUT") from None
        except requests.exceptions.RequestException as exc:
            if _x64dbg_never_sent(exc):
                if attempt + 1 < attempts:
                    continue
                raise _IdaFailure(f"No ida-pro-mcp server answered at {endpoint} ({exc}).", "IDA_MISSING") from None
            if read_only and attempt + 1 < attempts:
                continue
            if not read_only:
                raise _IdaFailure(
                    f"IDA MCP took {method!r} but the connection broke before a reply ({exc}).",
                    "IDA_UNCERTAIN",
                ) from None
            raise _IdaFailure(f"Transport error talking to IDA MCP: {exc}", "IDA_MISSING") from None

        if 300 <= response.status_code < 400:
            raise _IdaFailure(
                f"Refusing HTTP {response.status_code} redirect from IDA MCP endpoint {endpoint}.",
                "IDA_REMOTE_REFUSED",
            )
        if response.status_code >= 400:
            code = _ida_classify(response.text) if response.status_code < 500 else "IDA_ERROR"
            raise _IdaFailure(f"IDA MCP HTTP {response.status_code}: {response.text[:200]}", code)
        try:
            payload = response.json()
        except ValueError as exc:
            raise _IdaFailure(f"Invalid JSON from IDA MCP: {exc}", "IDA_ERROR") from None
        if not isinstance(payload, dict):
            raise _IdaFailure("Unexpected non-object JSON-RPC response from IDA MCP.", "IDA_ERROR")
        resp_id = payload.get("id")
        if "id" in payload and (isinstance(resp_id, bool) or resp_id != req_id):
            raise _IdaFailure(
                f"IDA MCP JSON-RPC response id mismatch (expected {req_id!r}, got {resp_id!r}).",
                "IDA_ERROR",
            )
        rpc_error = payload.get("error")
        if isinstance(rpc_error, dict):
            msg = str(rpc_error.get("message") or "IDA MCP JSON-RPC error")
            raise _IdaFailure(msg, _ida_classify(msg))
        if rpc_error:
            msg = str(rpc_error)
            raise _IdaFailure(msg, _ida_classify(msg))
        if "result" not in payload:
            raise _IdaFailure("Malformed JSON-RPC response from IDA MCP (missing 'result').", "IDA_ERROR")
        return payload.get("result")
    raise _IdaFailure(f"IDA MCP request {method!r} failed.", "IDA_ERROR")


def _ida_extract_structured_error(payload: Any, *, check_result_list: bool = True) -> Optional[str]:
    if isinstance(payload, dict):
        if payload.get("error"):
            return str(payload["error"])
        if "result" in payload:
            inner = payload.get("result")
            if isinstance(inner, dict):
                return _ida_extract_structured_error(inner, check_result_list=check_result_list)
            if check_result_list and isinstance(inner, list):
                return _ida_extract_structured_error(inner, check_result_list=check_result_list)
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


def _ida_schema_for(endpoint: str, tool_name: str, args: dict) -> Optional[dict]:
    if not args or not any(isinstance(v, str) for v in args.values()):
        return None
    with _IDA_SCHEMAS_LOCK:
        cached = _IDA_SCHEMAS.get(endpoint, {}).get(tool_name)
    if cached is not None:
        return cached
    try:
        listed = _ida_post(endpoint, "tools/list", {}, read_only=True)
    except _IdaFailure:
        return None
    tools = listed.get("tools", []) if isinstance(listed, dict) else []
    mapping: Dict[str, dict] = {}
    ro_mapping: Dict[str, bool] = {}
    for entry in tools:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        t_name = str(entry["name"])
        if isinstance(entry.get("inputSchema"), dict):
            mapping[t_name] = entry["inputSchema"]
        annotations = entry.get("annotations")
        if isinstance(annotations, dict) and "readOnlyHint" in annotations:
            if t_name in _IDA_UNSAFE_TOOLS or t_name in _IDA_MUTATING_TOOLS:
                ro_mapping[t_name] = False
            else:
                ro_mapping[t_name] = annotations["readOnlyHint"] is True
    if mapping or ro_mapping:
        with _IDA_SCHEMAS_LOCK:
            if len(_IDA_SCHEMAS) > 64:
                _IDA_SCHEMAS.clear()
            if len(_IDA_READ_ONLY_CACHE) > 64:
                _IDA_READ_ONLY_CACHE.clear()
            if mapping:
                _IDA_SCHEMAS.setdefault(endpoint, {}).update(mapping)
            if ro_mapping:
                _IDA_READ_ONLY_CACHE.setdefault(endpoint, {}).update(ro_mapping)
    return mapping.get(tool_name)


def _ida_call_tool(endpoint: str, tool_name: str, args: Optional[dict] = None,
                   *, allow_remote: bool = False, allow_unsafe: bool = False,
                   fetch_full: bool = False, timeout: float = _IDA_READ_TIMEOUT) -> dict:
    name = str(tool_name or "").strip()
    if not name:
        raise _IdaFailure("Tool name is required.", "IDA_ERROR")
    if name in _IDA_UNSAFE_TOOLS and not allow_unsafe:
        raise _IdaFailure(
            f"Refusing unsafe IDA tool {name!r}; set allow_unsafe=true (?ext=unsafe) to opt in.",
            "IDA_UNSAFE_REFUSED",
        )
    raw_args = dict(args or {})
    schema = _ida_schema_for(endpoint, name, raw_args)
    coerced_args = _restore_schema_types(schema, raw_args) if schema else raw_args
    with _IDA_SCHEMAS_LOCK:
        ro_hint = _IDA_READ_ONLY_CACHE.get(endpoint, {}).get(name)
    if name in _IDA_READ_ONLY_TOOLS:
        read_only = True
    elif name in _IDA_UNSAFE_TOOLS or name in _IDA_MUTATING_TOOLS:
        read_only = False
    else:
        read_only = bool(ro_hint)
    result = _ida_post(
        endpoint, "tools/call", {"name": name, "arguments": coerced_args},
        timeout=timeout, read_only=read_only,
    )
    if not isinstance(result, dict):
        return {"tool": name, "data": result, "truncated": False}
    content = result.get("content") or []
    text_parts = [str(item.get("text")) for item in content if isinstance(item, dict) and item.get("text")]
    text_body = "\n".join(text_parts)
    if result.get("isError"):
        msg = text_body or str(result.get("structuredContent") or f"IDA tool {name!r} failed.")
        raise _IdaFailure(msg, _ida_classify(msg))
    payload = result.get("structuredContent")
    if payload is None and text_body:
        try:
            payload = json.loads(text_body)
        except ValueError:
            payload = text_body
    check_list_errors = name not in ("rename", "set_comments", "set_type")
    structured_err = _ida_extract_structured_error(payload, check_result_list=check_list_errors)
    if structured_err:
        raise _IdaFailure(structured_err, _ida_classify(structured_err))

    meta = (result.get("_meta") or {}).get("ida_mcp") if isinstance(result.get("_meta"), dict) else {}
    if not isinstance(meta, dict):
        meta = {}
    truncated = bool(meta.get("output_truncated"))
    download_url = str(meta.get("download_url") or "")
    if truncated and fetch_full and download_url:
        import posixpath

        try:
            base = urlparse(endpoint)
            target = download_url if "://" in download_url else urlunparse(
                (base.scheme, base.netloc, download_url if download_url.startswith("/") else "/" + download_url, "", "", "")
            )
            t_parsed = urlparse(target)
        except ValueError as exc:
            raise _IdaFailure(f"Invalid IDA overflow download URL: {exc}", "IDA_TRUNCATED") from None
        if not allow_remote and not _ida_is_loopback(t_parsed.hostname):
            raise _IdaFailure("Refusing non-loopback overflow download.", "IDA_REMOTE_REFUSED")
        if (t_parsed.scheme, t_parsed.netloc) != (base.scheme, base.netloc):
            raise _IdaFailure("Unexpected cross-origin overflow download URL.", "IDA_TRUNCATED")
        if t_parsed.query or t_parsed.params or t_parsed.fragment:
            raise _IdaFailure("Unexpected query or fragment in IDA overflow download URL.", "IDA_TRUNCATED")

        raw_path = t_parsed.path or ""
        unquoted_path = raw_path
        has_backslash = "\\" in raw_path
        has_dotdot = ".." in raw_path.split("/")
        has_ctrl = any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_path)
        for _ in range(3):
            nxt_unq = unquote(unquoted_path)
            if "\\" in nxt_unq:
                has_backslash = True
            if ".." in nxt_unq.split("/"):
                has_dotdot = True
            if any(ord(c) < 0x20 or ord(c) == 0x7F for c in nxt_unq):
                has_ctrl = True
            if nxt_unq == unquoted_path:
                break
            unquoted_path = nxt_unq
        if (
            has_backslash
            or has_dotdot
            or has_ctrl
            or "%" in unquoted_path
            or not posixpath.normpath(unquoted_path).startswith("/output/")
        ):
            raise _IdaFailure("Unexpected overflow download path.", "IDA_TRUNCATED")
        try:
            dl_kwargs: Dict[str, Any] = {"timeout": _IDA_READ_TIMEOUT, "allow_redirects": False}
            dl_is_loopback = _ida_is_loopback(t_parsed.hostname)
            if not allow_remote or dl_is_loopback:
                dl_kwargs["proxies"] = {"http": None, "https": None, "all": None}
            get_fn = (
                _ida_no_env_session().get
                if dl_is_loopback and requests.get is _IDA_ORIG_REQUESTS_GET
                else requests.get
            )
            resp = get_fn(target, **dl_kwargs)
            if 300 <= resp.status_code < 400:
                raise _IdaFailure("Refusing redirect on IDA overflow download.", "IDA_TRUNCATED")
            resp.raise_for_status()
            payload = resp.json()
            truncated = False
        except _IdaFailure:
            raise
        except (requests.exceptions.RequestException, ValueError) as exc:
            raise _IdaFailure(f"Failed to fetch truncated IDA output: {exc}", "IDA_TRUNCATED") from None
        dl_err = _ida_extract_structured_error(payload, check_result_list=check_list_errors)
        if dl_err:
            raise _IdaFailure(dl_err, _ida_classify(dl_err))

    return {
        "tool": name,
        "data": payload,
        "text": text_body,
        "truncated": truncated,
        "download_url": download_url or None,
    }


def _ida_read_resource(endpoint: str, uri: str) -> Any:
    result = _ida_post(endpoint, "resources/read", {"uri": uri}, read_only=True)
    if isinstance(result, dict):
        contents = result.get("contents") or []
        if isinstance(contents, list) and contents and isinstance(contents[0], dict):
            text = contents[0].get("text")
            if text is not None:
                try:
                    return json.loads(str(text))
                except ValueError:
                    return str(text)
    return result


def _ida_read_metadata(endpoint: str) -> dict:
    data = _ida_read_resource(endpoint, "ida://idb/metadata")
    if not isinstance(data, dict):
        raise _IdaFailure("Unexpected metadata payload from ida://idb/metadata.", "IDA_ERROR")
    if data.get("error"):
        err = str(data["error"])
        raise _IdaFailure(err, _ida_classify(err))
    return data


def _ida_discover_instances(*, allow_remote: bool = False) -> list:
    inst_dir = _ida_instances_dir()
    if not os.path.isdir(inst_dir):
        return []
    found = []
    for name in sorted(os.listdir(inst_dir)):
        if not (name.startswith("instance_") and name.endswith(".json")):
            continue
        try:
            with open(os.path.join(inst_dir, name), "r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError):
            continue
        if not isinstance(raw, dict):
            continue
        raw_port = raw.get("port")
        if not raw_port or isinstance(raw_port, bool):
            continue
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            continue
        if not (1 <= port <= 65535):
            continue
        raw_pid = raw.get("pid")
        pid_int = None
        if not isinstance(raw_pid, bool) and raw_pid not in (None, ""):
            try:
                pid_int = int(raw_pid)
            except (TypeError, ValueError):
                pid_int = None
        if pid_int is not None and not _ida_pid_alive(pid_int):
            continue
        raw_host = raw.get("host")
        if not raw_host or not str(raw_host).strip():
            continue
        host = _ida_connectable_host(raw_host)
        if not allow_remote and not _ida_is_loopback(host):
            continue
        try:
            endpoint = _ida_validate_url(_core_ida_format_endpoint_url(host, port), allow_remote=allow_remote)
            health = _ida_call_tool(endpoint, "server_health", {}, allow_remote=allow_remote, timeout=1.5).get("data")
        except (ValueError, _IdaFailure):
            continue
        if not isinstance(health, dict):
            continue
        found.append({
            "host": host, "port": port, "endpoint": endpoint,
            "health": health, "binary": raw.get("binary", ""),
            "pid": pid_int,
            "backend": raw.get("backend") or health.get("backend") or "gui",
        })
    return found


def _ida_select_endpoint(ida_port: int | None = None, ida_url: str = "",
                         *, md5: str = "", binary_path: str = "") -> tuple[str, dict]:
    settings = _ida_settings()
    if not settings["enabled"]:
        raise _IdaFailure(
            'IDA integration is disabled. Set GHYDRA_IDA=1 or {"ida": {"enabled": true}} in ~/.ghydra/config.json.',
            "IDA_DISABLED",
        )
    allow_remote = bool(settings["allow_remote"])
    allow_unsafe = bool(settings["allow_unsafe"])
    explicit_url = (ida_url or "").strip()
    explicit_port = _ida_validate_raw_port(ida_port) if ida_port is not None else 0
    cfg_url = (settings["url"] or "").strip()
    cfg_port = int(settings["port"] or 0)
    if explicit_url:
        return _ida_validate_url(explicit_url, allow_remote=allow_remote, allow_unsafe=allow_unsafe), settings
    if explicit_port:
        host = _ida_connectable_host(settings["host"])
        try:
            raw_ep = _core_ida_format_endpoint_url(host, explicit_port)
        except ValueError as exc:
            raise _IdaFailure(str(exc), "IDA_ERROR") from exc
        return _ida_validate_url(raw_ep, allow_remote=allow_remote, allow_unsafe=allow_unsafe), settings
    if cfg_url:
        return _ida_validate_url(cfg_url, allow_remote=allow_remote, allow_unsafe=allow_unsafe), settings
    if cfg_port:
        host = _ida_connectable_host(settings["host"])
        try:
            raw_ep = _core_ida_format_endpoint_url(host, cfg_port)
        except ValueError as exc:
            raise _IdaFailure(str(exc), "IDA_ERROR") from exc
        return _ida_validate_url(raw_ep, allow_remote=allow_remote, allow_unsafe=allow_unsafe), settings
    raw_section = _ida_config_raw_section()
    _ida_validate_raw_port(_ida_raw_port_for_validation(raw_section))
    instances = _ida_discover_instances(allow_remote=allow_remote)
    configured_host = str(raw_section.get("host") or os.environ.get("GHYDRA_IDA_HOST") or "").strip()
    if configured_host:
        want_host = _ida_connectable_host(configured_host).lower()
        instances = [inst for inst in instances if str(inst.get("host") or "").lower() == want_host]
        if not instances:
            raise _IdaFailure(
                f"No running ida-pro-mcp instance found on configured host {configured_host!r}.",
                "IDA_MISSING",
            )
    if not instances:
        raise _IdaFailure("No running ida-pro-mcp instances found; pass ida_port or ida_url.", "IDA_MISSING")
    if len(instances) > 1:
        want_md5 = _core_ida_is_valid_md5(md5)
        want_path = _core_ida_normalize_binary_path(binary_path) if binary_path else ""
        for inst in instances:
            if inst.get("metadata") is None and (inst.get("health") or {}).get("status") != "busy":
                try:
                    inst["metadata"] = _ida_read_metadata(inst["endpoint"])
                except _IdaFailure:
                    inst["metadata"] = {}
        if want_md5:
            md5_matches = [
                inst for inst in instances
                if _core_ida_is_valid_md5((inst.get("metadata") or {}).get("md5")) == want_md5
            ]
            if len(md5_matches) == 1:
                return _ida_validate_url(md5_matches[0]["endpoint"], allow_remote=allow_remote, allow_unsafe=allow_unsafe), settings
            if len(md5_matches) > 1:
                ports = ", ".join(str(i["port"]) for i in md5_matches)
                raise _IdaFailure(f"Multiple IDA instances match MD5 {want_md5} ({ports}); pass ida_port.", "IDA_AMBIGUOUS_INSTANCE")
            if any(_core_ida_is_valid_md5((inst.get("metadata") or {}).get("md5")) for inst in instances):
                raise _IdaFailure(f"No open IDA instance matches MD5 {want_md5}.", "IDA_NOT_SAME_BINARY")
        if want_path:
            path_matches = []
            for inst in instances:
                cand = (
                    (inst.get("metadata") or {}).get("path")
                    or (inst.get("health") or {}).get("input_path")
                    or inst.get("binary")
                    or ""
                )
                if cand and _core_ida_normalize_binary_path(str(cand)) == want_path:
                    path_matches.append(inst)
            if len(path_matches) == 1:
                return _ida_validate_url(path_matches[0]["endpoint"], allow_remote=allow_remote, allow_unsafe=allow_unsafe), settings
            if len(path_matches) > 1:
                ports = ", ".join(str(i["port"]) for i in path_matches)
                raise _IdaFailure(f"Multiple IDA instances match {binary_path!r} ({ports}); pass ida_port.", "IDA_AMBIGUOUS_INSTANCE")
            raise _IdaFailure(f"No open IDA instance matches binary {binary_path!r}.", "IDA_NOT_SAME_BINARY")
        ports = ", ".join(str(i["port"]) for i in instances)
        raise _IdaFailure(f"Multiple IDA instances running ({ports}); pass ida_port or ida_url.", "IDA_AMBIGUOUS_INSTANCE")
    return _ida_validate_url(instances[0]["endpoint"], allow_remote=allow_remote, allow_unsafe=allow_unsafe), settings


def _ida_resolve_target(endpoint: str, target: str, settings: dict) -> str:
    text = str(target or "").strip()
    if not text:
        raise _IdaFailure("Target function or address is required.", "IDA_ERROR")
    lowered = text.lower()
    explicit_addr = lowered.startswith("0x") or (":" in text and "::" not in text)
    if explicit_addr:
        parsed_ea = _core_ida_parse_ea(text)
        if parsed_ea is None:
            raise _IdaFailure(f"Invalid IDA address {target!r}.", "IDA_ERROR")
        return hex(parsed_ea)
    bare_hex = any(c.isdigit() for c in text) and bool(re.fullmatch(r"[0-9a-fA-F]+", text))

    def _fallback_bare_hex() -> Optional[str]:
        if not bare_hex:
            return None
        parsed_ea = _core_ida_parse_ea(text)
        return hex(parsed_ea) if parsed_ea is not None else None

    try:
        res = _ida_call_tool(
            endpoint, "lookup_funcs", {"queries": text},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
        )
    except _IdaFailure as exc:
        if exc.code == "IDA_NOT_FOUND":
            fb = _fallback_bare_hex()
            if fb is not None:
                return fb
        raise
    data = res.get("data")
    items = data.get("result") if isinstance(data, dict) and isinstance(data.get("result"), list) else data
    if isinstance(items, list) and items and isinstance(items[0], dict):
        if items[0].get("error"):
            err_msg = str(items[0]["error"])
            err_code = _ida_classify(err_msg)
            if err_code == "IDA_NOT_FOUND":
                fb = _fallback_bare_hex()
                if fb is not None:
                    return fb
            raise _IdaFailure(err_msg, err_code)
        fn = items[0].get("fn")
        if isinstance(fn, dict) and fn.get("addr"):
            return str(fn["addr"])
    fb = _fallback_bare_hex()
    if fb is not None:
        return fb
    raise _IdaFailure(f"Function or address {target!r} not found in IDA.", "IDA_NOT_FOUND")


def _ida_unwrap_list(data: Any) -> list:
    if isinstance(data, list):
        return [i for i in data if isinstance(i, dict)]
    if isinstance(data, dict):
        for key in ("result", "data"):
            val = data.get(key)
            if isinstance(val, list):
                return [i for i in val if isinstance(i, dict)]
    return []


def _ida_correlate_binary(ghidra_info: dict, ida_meta: dict, ida_health: dict) -> dict:
    ver = _core_ida_verify_binary_identity(ghidra_info, ida_meta, ida_health)
    if not ver.get("ok"):
        raise _IdaFailure(
            str(ver.get("message") or "IDA binary does not match active Ghidra program."),
            str(ver.get("code") or "IDA_ERROR"),
        )
    return ver


def _ida_verify_binary(ghidra_info: dict, ida_meta: dict, ida_health: dict) -> tuple[int, int]:
    ver = _ida_correlate_binary(ghidra_info, ida_meta, ida_health)
    return int(ver["ghidra_base"]), int(ver["ida_base"])


def _ida_attach_overflow(payload: Any, res: dict, *, always_truncated: bool = False) -> dict:
    """Propagate ``truncated`` and ``download_url`` overflow metadata onto tool result dicts."""
    out = dict(payload) if isinstance(payload, dict) else {"value": payload}
    truncated = bool(res.get("truncated")) or bool(out.get("truncated"))
    if always_truncated or truncated:
        out["truncated"] = truncated
    download_url = res.get("download_url")
    if truncated and download_url:
        out["download_url"] = download_url
    return out


@mcp.tool()
@text_output
def ida_instances() -> dict:
    """Discover local ida-pro-mcp GUI and idalib worker instances.

    Returns:
        dict: Discovered instances with reachability, health, and binary metadata
    """
    try:
        settings = _ida_settings()
        if not settings["enabled"]:
            return _ida_error(
                'IDA integration is disabled. Set GHYDRA_IDA=1 or {"ida": {"enabled": true}} in ~/.ghydra/config.json.',
                code="IDA_DISABLED",
            )
        found = _ida_discover_instances(allow_remote=bool(settings["allow_remote"]))
        return {"success": True, "result": {"instances": found, "count": len(found)}}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_status(ida_port: int | None = None, ida_url: str = "") -> dict:
    """Inspect health and IDB metadata of an opt-in ida-pro-mcp server.

    Args:
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: Endpoint health, module name, IDB path, and Hex-Rays readiness
    """
    try:
        endpoint, settings = _ida_select_endpoint(ida_port, ida_url)
        health = _ida_call_tool(
            endpoint, "server_health", {},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
        ).get("data") or {}
        meta = {}
        if isinstance(health, dict) and health.get("status") != "busy":
            try:
                meta = _ida_read_metadata(endpoint)
            except _IdaFailure:
                meta = {}
        return {"success": True, "result": {"endpoint": endpoint, "health": health, "metadata": meta}}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_survey(detail_level: str = "standard", fetch_full: bool = False,
               ida_port: int | None = None, ida_url: str = "") -> dict:
    """Run IDA Pro's single-call binary triage via survey_binary.

    Args:
        detail_level: 'standard' (default) or 'minimal' for >10k functions
        fetch_full: Fetch full /output/<id>.json blob when output exceeds 50k chars
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: Binary metadata, segment layout, imports, and call graph summary
    """
    try:
        endpoint, settings = _ida_select_endpoint(ida_port, ida_url)
        res = _ida_call_tool(
            endpoint, "survey_binary", {"detail_level": detail_level},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
            fetch_full=fetch_full, timeout=120.0,
        )
        s_data = res.get("data") or {}
        if isinstance(s_data, dict) and "metadata" not in s_data and "statistics" not in s_data and isinstance(s_data.get("result"), dict):
            s_data = s_data["result"]
        return {"success": True, "result": _ida_attach_overflow(s_data, res)}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_functions(offset: int = 0, count: int = 100, filter_pattern: str = "",
                  fetch_full: bool = False, ida_port: int | None = None,
                  ida_url: str = "") -> dict:
    """List functions in the open IDA database with pagination and filtering.

    Args:
        offset: Starting function offset (default: 0)
        count: Maximum functions to return (default: 100)
        filter_pattern: Optional substring/glob filter on function name
        fetch_full: Fetch overflow JSON when output exceeds 50k chars (default: False)
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: Paginated function list (data, next_offset, total) and overflow metadata
    """
    try:
        endpoint, settings = _ida_select_endpoint(ida_port, ida_url)
        res = _ida_call_tool(
            endpoint, "list_funcs",
            {"queries": {"offset": int(offset), "count": int(count), "filter": str(filter_pattern or "")}},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
            fetch_full=fetch_full,
        )
        page = _core_ida_normalize_page_payload(res.get("data"), item_key="data")
        if page.get("error"):
            err = str(page["error"])
            raise _IdaFailure(err, _ida_classify(err))
        return {"success": True, "result": _ida_attach_overflow(page, res)}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_decompile(target: str, include_addresses: bool = True,
                  max_lines: int = 500, offset: int = 0, fetch_full: bool = False,
                  ida_port: int | None = None, ida_url: str = "") -> dict:
    """Decompile a function or address in IDA Pro using Hex-Rays.

    Args:
        target: Target address ('0x140001000') or function name ('main')
        include_addresses: Include inline address comments (default: True)
        max_lines: Maximum lines to return (default: 500)
        offset: Starting line offset (default: 0)
        fetch_full: Fetch overflow JSON when Hex-Rays output exceeds 50k chars
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: Decompiled C pseudocode and truncation status
    """
    try:
        endpoint, settings = _ida_select_endpoint(ida_port, ida_url)
        resolved = _ida_resolve_target(endpoint, target, settings)
        res = _ida_call_tool(
            endpoint, "decompile",
            {"addr": resolved, "include_addresses": bool(include_addresses), "max_lines": int(max_lines), "offset": int(offset)},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
            fetch_full=fetch_full,
        )
        d_data = res.get("data") or {}
        if isinstance(d_data, dict) and "code" not in d_data and isinstance(d_data.get("result"), dict):
            d_data = d_data["result"]
        return {"success": True, "result": _ida_attach_overflow(d_data, res, always_truncated=True)}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_disasm(target: str, max_instructions: int = 200, offset: int = 0,
               fetch_full: bool = False, ida_port: int | None = None, ida_url: str = "") -> dict:
    """Disassemble a function or address in IDA Pro.

    Args:
        target: Target address or function name
        max_instructions: Maximum instructions to return (default: 200)
        offset: Starting instruction offset (default: 0)
        fetch_full: Fetch overflow JSON if truncated
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: Disassembly lines and function metadata
    """
    try:
        endpoint, settings = _ida_select_endpoint(ida_port, ida_url)
        resolved = _ida_resolve_target(endpoint, target, settings)
        res = _ida_call_tool(
            endpoint, "disasm",
            {"addr": resolved, "max_instructions": int(max_instructions), "offset": int(offset)},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
            fetch_full=fetch_full,
        )
        asm_data = res.get("data") or {}
        if isinstance(asm_data, dict) and "lines" not in asm_data and "asm" not in asm_data and isinstance(asm_data.get("result"), dict):
            asm_data = asm_data["result"]
        return {"success": True, "result": _ida_attach_overflow(asm_data, res)}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_xrefs(target: str, direction: str = "both", xref_type: str = "any",
              limit: int = 100, offset: int = 0, fetch_full: bool = False,
              ida_port: int | None = None, ida_url: str = "") -> dict:
    """Query IDA cross-references to and/or from a symbol or address.

    Args:
        target: Address or symbol name
        direction: Cross-reference direction ('to', 'from', or 'both')
        xref_type: Reference filter ('any', 'code', or 'data')
        limit: Maximum cross-references to return (default: 100)
        offset: Pagination offset (default: 0)
        fetch_full: Fetch overflow JSON when output exceeds 50k chars (default: False)
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: Cross-reference entries with caller/callee context and overflow metadata
    """
    try:
        endpoint, settings = _ida_select_endpoint(ida_port, ida_url)
        res = _ida_call_tool(
            endpoint, "xref_query",
            {"queries": {"addr": str(target), "direction": str(direction or "both"), "xref_type": str(xref_type or "any"), "count": int(limit), "offset": int(offset)}},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
            fetch_full=fetch_full,
        )
        page = _core_ida_normalize_page_payload(res.get("data"), item_key="xrefs")
        if page.get("error"):
            err = str(page["error"])
            raise _IdaFailure(err, _ida_classify(err))
        return {"success": True, "result": _ida_attach_overflow(page, res)}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_strings(pattern: str = ".*", limit: int = 100, offset: int = 0,
                fetch_full: bool = False, ida_port: int | None = None,
                ida_url: str = "") -> dict:
    """Search strings in the active IDA Pro database using regex.

    Args:
        pattern: Case-insensitive regex pattern (default: '.*')
        limit: Maximum matches to return (default: 100)
        offset: Pagination offset (default: 0)
        fetch_full: Fetch overflow JSON if truncated
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: Matching IDA strings with addresses and total count
    """
    try:
        endpoint, settings = _ida_select_endpoint(ida_port, ida_url)
        res = _ida_call_tool(
            endpoint, "find_regex",
            {"pattern": str(pattern or ".*"), "limit": int(limit), "offset": int(offset)},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
            fetch_full=fetch_full,
        )
        return {"success": True, "result": _ida_attach_overflow(res.get("data") or {}, res)}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_correlate(ida_addr: str = "", ghidra_addr: str = "",
                  port: int | None = None, ida_port: int | None = None,
                  ida_url: str = "") -> dict:
    """Correlate the active Ghidra program with IDA Pro and translate addresses by RVA.

    Args:
        ida_addr: Optional IDA address to translate to Ghidra's image base
        ghidra_addr: Optional Ghidra address to translate to IDA's image base
        port: Specific Ghidra instance port (optional)
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: Image bases, delta, match basis, and optional translated addresses
    """
    try:
        settings_pre = _ida_settings()
        if not settings_pre["enabled"]:
            return _ida_error(
                'IDA integration is disabled. Set GHYDRA_IDA=1 or {"ida": {"enabled": true}} in ~/.ghydra/config.json.',
                code="IDA_DISABLED",
            )
        ghidra_port = _get_instance_port(port)
        prog_resp = safe_get(ghidra_port, "program")
        if not isinstance(prog_resp, dict) or prog_resp.get("success") is False or prog_resp.get("error"):
            msg = (prog_resp.get("error") or prog_resp.get("message")) if isinstance(prog_resp, dict) else prog_resp
            return _ida_error(str(msg or "Ghidra /program failed"), code="IDA_ERROR")
        ghidra_info = prog_resp.get("result") if isinstance(prog_resp.get("result"), dict) else prog_resp
        endpoint, settings = _ida_select_endpoint(
            ida_port,
            ida_url,
            md5=str(ghidra_info.get("executableMD5") or ghidra_info.get("executableMd5") or ghidra_info.get("md5") or ""),
            binary_path=str(ghidra_info.get("executablePath") or ghidra_info.get("path") or ""),
        )
        health = _ida_call_tool(
            endpoint, "server_health", {},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
        ).get("data") or {}
        meta = _ida_read_metadata(endpoint)
        ver = _ida_correlate_binary(ghidra_info, meta, health if isinstance(health, dict) else {})
        g_base = int(ver["ghidra_base"])
        i_base = int(ver["ida_base"])
        g_space = ver.get("ghidra_base_space")
        i_space = ver.get("ida_base_space")
        out: Dict[str, Any] = {
            "ghidra_program": ghidra_info.get("name") or os.path.basename(str(ghidra_info.get("executablePath") or ghidra_info.get("path") or "")) or "?",
            "ida_module": meta.get("module") or (health.get("module") if isinstance(health, dict) else "") or "?",
            "matched_by": str(ver["matched_by"]),
            "ghidra_image_base": _ida_format_spaced_addr(g_base, g_space),
            "ida_image_base": _ida_format_spaced_addr(i_base, i_space),
            "ghidra_base_space": g_space,
            "ida_base_space": i_space,
            "delta": hex(g_base - i_base),
        }
        if ida_addr:
            sp, ea = _core_ida_parse_ea_with_space(ida_addr)
            if ea is None or ea < 0 or not _core_ida_is_image_address_space(sp, i_space):
                return _ida_error(f"Invalid or non-image IDA address {ida_addr!r}.", code="IDA_ERROR")
            rva = ea - i_base
            if rva < 0 or (g_base + rva) < 0:
                return _ida_error(f"IDA address {ida_addr!r} falls below image base {_ida_format_spaced_addr(i_base, i_space)}.", code="IDA_ERROR")
            out["translated_ghidra_address"] = _ida_format_spaced_addr(g_base + rva, g_space)
        if ghidra_addr:
            sp, ea = _core_ida_parse_ea_with_space(ghidra_addr)
            if ea is None or ea < 0 or not _core_ida_is_image_address_space(sp, g_space):
                return _ida_error(f"Invalid or non-image Ghidra address {ghidra_addr!r}.", code="IDA_ERROR")
            rva = ea - g_base
            if rva < 0 or (i_base + rva) < 0:
                return _ida_error(f"Ghidra address {ghidra_addr!r} falls below image base {_ida_format_spaced_addr(g_base, g_space)}.", code="IDA_ERROR")
            out["translated_ida_address"] = _ida_format_spaced_addr(i_base + rva, i_space)
        return {"success": True, "result": out}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


def _ida_collect_ghidra_functions(ghidra_port: int, max_functions: int) -> tuple[list, Optional[int], bool]:
    limit = int(max_functions)
    collected = []
    seen_keys = set()
    total_reported = None
    offset = 0
    has_more = False
    max_pages = max(20, (limit // 100) + 5)

    for page_idx in range(max_pages):
        remaining = limit - len(collected)
        if remaining <= 0:
            break
        page_limit = min(remaining, 1000)
        params = {"limit": page_limit} if page_idx == 0 else {"offset": offset, "limit": page_limit}
        resp = safe_get(ghidra_port, "functions", params)
        if not isinstance(resp, dict) or resp.get("success") is False or resp.get("error"):
            msg = (resp.get("error") or resp.get("message")) if isinstance(resp, dict) else resp
            raise _IdaFailure(str(msg or "Ghidra /functions failed"), "IDA_ERROR")
        meta = resp.get("meta") if isinstance(resp.get("meta"), dict) else {}
        raw_total = meta.get("total") if "total" in meta else resp.get("total")
        if total_reported is None and isinstance(raw_total, int) and not isinstance(raw_total, bool):
            total_reported = int(raw_total)
        links = resp.get("_links") if isinstance(resp.get("_links"), dict) else {}
        has_next_link = bool(links.get("next"))

        page_items = _ida_unwrap_list(resp)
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


def _ida_collect_ida_sync_functions(endpoint: str, settings: dict, max_functions: int) -> tuple[list, Optional[int], bool]:
    limit = int(max_functions)
    collected = []
    seen_keys = set()
    total_reported = None
    offset = 0
    has_more = False
    max_pages = max(20, (limit // 50) + 5)

    for _page in range(max_pages):
        remaining = limit - len(collected)
        if remaining <= 0:
            break
        page_count = min(remaining, 1000)
        ida_res = _ida_call_tool(
            endpoint, "list_funcs", {"queries": {"offset": offset, "count": page_count, "filter": ""}},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
            fetch_full=True,
        )
        ida_page = _core_ida_normalize_page_payload(ida_res.get("data"), item_key="data")
        if ida_page.get("error"):
            err = str(ida_page["error"])
            raise _IdaFailure(err, _ida_classify(err))
        if ida_res.get("truncated") or ida_page.get("truncated"):
            raise _IdaFailure(
                "IDA function listing was truncated and could not be fetched in full.",
                "IDA_TRUNCATED",
            )
        ida_cursor = ida_page.get("cursor")
        cursor_done = isinstance(ida_cursor, dict) and ida_cursor.get("done") is True
        nxt = _core_ida_next_disasm_offset(ida_page, offset)
        if (
            (isinstance(ida_cursor, dict) and ida_cursor.get("cancelled") is True)
            or (nxt is None and _core_ida_cursor_incomplete(ida_page, offset))
        ):
            raise _IdaFailure(
                "IDA function listing returned an incomplete or cancelled cursor.",
                "IDA_TRUNCATED",
            )
        raw_total = ida_page.get("total")
        if total_reported is None and isinstance(raw_total, int) and not isinstance(raw_total, bool):
            total_reported = int(raw_total)
        page_items = _ida_unwrap_list(ida_page)
        added = 0
        for item in page_items:
            raw_addr = item.get("addr") if item.get("addr") is not None else item.get("address")
            norm_addr = _ida_norm_addr(raw_addr)
            key = norm_addr.lower() or str(item.get("name") or "")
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
                raise _IdaFailure(
                    "IDA list_funcs returned an empty or duplicate page before reaching the next offset.",
                    "IDA_TRUNCATED",
                )
            offset = nxt
            continue
        if not cursor_done and total_reported is not None and offset + len(page_items) < total_reported and page_items and added > 0:
            offset += len(page_items)
            continue
        has_more = (not cursor_done) and total_reported is not None and len(collected) < total_reported
        break
    else:
        has_more = True

    return collected[:limit], total_reported, bool(has_more)


@mcp.tool()
@text_output
def ida_sync(direction: str = "ghidra-to-ida", apply: bool = False,
             include_comments: bool = True, include_signatures: bool = False,
             overwrite_named: bool = False, max_functions: int = 1000,
             port: int | None = None, ida_port: int | None = None,
             ida_url: str = "") -> dict:
    """Diff or sync function names, comments, and signatures between Ghidra and IDA Pro.

    Args:
        direction: Sync direction ('ghidra-to-ida' or 'ida-to-ghidra')
        apply: Apply planned edits instead of returning a dry-run preview (default: False)
        include_comments: Include function comments in the sync plan (default: True)
        include_signatures: Include C function prototypes in the sync plan (default: False)
        overwrite_named: Overwrite non-generic names/comments on the destination (default: False)
        max_functions: Maximum functions to fetch from each side (default: 1000)
        port: Specific Ghidra instance port (optional)
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: Sync summary, planned/applied renames, comments, signatures, and conflicts
    """
    try:
        if direction not in _CORE_IDA_SYNC_DIRECTIONS:
            return _ida_error(f"Unsupported sync direction {direction!r}.", code="IDA_ERROR")
        if isinstance(max_functions, bool):
            return _ida_error(f"Invalid max_functions {max_functions!r}; expected positive integer.", code="IDA_ERROR")
        try:
            max_fns = int(max_functions)
        except (TypeError, ValueError):
            return _ida_error(f"Invalid max_functions {max_functions!r}; expected positive integer.", code="IDA_ERROR")
        if max_fns <= 0:
            return _ida_error(f"Invalid max_functions {max_fns}; expected > 0.", code="IDA_ERROR")
        settings_pre = _ida_settings()
        if not settings_pre["enabled"]:
            return _ida_error(
                'IDA integration is disabled. Set GHYDRA_IDA=1 or {"ida": {"enabled": true}} in ~/.ghydra/config.json.',
                code="IDA_DISABLED",
            )
        ghidra_port = _get_instance_port(port)
        prog_resp = safe_get(ghidra_port, "program")
        if not isinstance(prog_resp, dict) or prog_resp.get("success") is False or prog_resp.get("error"):
            msg = (prog_resp.get("error") or prog_resp.get("message")) if isinstance(prog_resp, dict) else prog_resp
            return _ida_error(str(msg or "Ghidra /program failed"), code="IDA_ERROR")
        ghidra_info = prog_resp.get("result") if isinstance(prog_resp.get("result"), dict) else prog_resp
        endpoint, settings = _ida_select_endpoint(
            ida_port,
            ida_url,
            md5=str(ghidra_info.get("executableMD5") or ghidra_info.get("executableMd5") or ghidra_info.get("md5") or ""),
            binary_path=str(ghidra_info.get("executablePath") or ghidra_info.get("path") or ""),
        )
        health = _ida_call_tool(
            endpoint, "server_health", {},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
        ).get("data") or {}
        meta = _ida_read_metadata(endpoint)
        ver = _ida_correlate_binary(ghidra_info, meta, health if isinstance(health, dict) else {})
        g_base_arg = _ida_format_spaced_addr(int(ver["ghidra_base"]), ver.get("ghidra_base_space"))
        i_base_arg = _ida_format_spaced_addr(int(ver["ida_base"]), ver.get("ida_base_space"))

        ghidra_funcs, ghidra_total, ghidra_truncated = _ida_collect_ghidra_functions(ghidra_port, max_fns)
        ida_funcs, ida_total, ida_truncated = _ida_collect_ida_sync_functions(endpoint, settings, max_fns)
        pairs = _core_ida_matched_pairs(ghidra_funcs, ida_funcs, g_base_arg, i_base_arg)
        if pairs and (include_comments or include_signatures):
            for pair in pairs:
                g_fn = pair.get("ghidra")
                if not isinstance(g_fn, dict):
                    continue
                need_cmt = include_comments and g_fn.get("comment") is None and g_fn.get("plateComment") is None
                need_sig = include_signatures and g_fn.get("signature") is None
                if not (need_cmt or need_sig):
                    continue
                try:
                    resp = safe_get(ghidra_port, f"functions/{quote(str(pair['ghidra_addr']), safe='')}")
                except Exception:
                    resp = None
                if not isinstance(resp, dict) or resp.get("success") is False or resp.get("error"):
                    if need_cmt:
                        g_fn["_comment_unknown"] = True
                    if need_sig:
                        g_fn["_signature_unknown"] = True
                    continue
                detail = resp.get("result") if isinstance(resp.get("result"), dict) else (resp if "result" not in resp else None)
                if not isinstance(detail, dict) or detail.get("error"):
                    if need_cmt:
                        g_fn["_comment_unknown"] = True
                    if need_sig:
                        g_fn["_signature_unknown"] = True
                    continue
                if need_cmt:
                    if "comment" not in detail and "plateComment" not in detail:
                        g_fn["_comment_unknown"] = True
                    else:
                        g_fn["comment"] = str(detail.get("comment") or "").strip() or str(detail.get("plateComment") or "").strip()
                if need_sig:
                    if "signature" not in detail:
                        g_fn["_signature_unknown"] = True
                    else:
                        g_fn["signature"] = str(detail.get("signature") or "").strip()

        if include_signatures and pairs:
            matched_ida = [p["ida"] for p in pairs]
            need_addrs = []
            name_counts = {}
            for fn in matched_ida:
                if not isinstance(fn, dict):
                    continue
                fn_name_val = str(fn.get("name") or "")
                if fn_name_val:
                    name_counts[fn_name_val] = name_counts.get(fn_name_val, 0) + 1
                if fn.get("signature") or fn.get("prototype") or fn.get("type"):
                    continue
                raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
                norm_addr = _ida_norm_addr(raw_addr)
                if norm_addr:
                    need_addrs.append(norm_addr)
            by_name = {}
            by_addr = {}
            resolved_addrs = set()
            resolved_names = set()
            failed_addrs = set()
            failed_names = set()
            for i in range(0, len(need_addrs), 100):
                chunk = need_addrs[i:i + 100]
                try:
                    p_res = _ida_call_tool(
                        endpoint, "export_funcs", {"addrs": chunk, "format": "prototypes"},
                        allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
                        fetch_full=True, timeout=120.0,
                    )
                except _IdaFailure as exc:
                    if exc.code in _IDA_FATAL_TRANSPORT_CODES:
                        raise
                    for a in chunk:
                        failed_addrs.add(str(a).lower())
                        ea = _core_ida_parse_ea(a)
                        if ea is not None:
                            failed_addrs.add(hex(ea))
                    continue
                raw_pdata = p_res.get("data") if isinstance(p_res, dict) else None
                if isinstance(raw_pdata, dict) and "functions" not in raw_pdata and isinstance(raw_pdata.get("result"), dict):
                    raw_pdata = raw_pdata["result"]
                p_data = raw_pdata if isinstance(raw_pdata, dict) else None
                if (
                    p_data is None
                    or p_res.get("truncated")
                    or p_data.get("truncated")
                    or p_data.get("error")
                    or _core_ida_cursor_incomplete(p_data, 0)
                    or _core_ida_next_disasm_offset(p_data, 0) is not None
                    or not isinstance(p_data.get("functions"), list)
                ):
                    for a in chunk:
                        failed_addrs.add(str(a).lower())
                        ea = _core_ida_parse_ea(a)
                        if ea is not None:
                            failed_addrs.add(hex(ea))
                    continue
                for entry in (p_data.get("functions") or []):
                    if not isinstance(entry, dict):
                        continue
                    if entry.get("error") or entry.get("truncated"):
                        raw_e = entry.get("addr") if entry.get("addr") is not None else entry.get("address")
                        e_addr = _ida_norm_addr(raw_e)
                        if e_addr:
                            failed_addrs.add(e_addr.lower())
                            ea = _core_ida_parse_ea(e_addr)
                            if ea is not None:
                                failed_addrs.add(hex(ea))
                        if entry.get("name"):
                            failed_names.add(str(entry["name"]))
                        continue
                    has_proto_key = any(k in entry for k in ("prototype", "signature", "type"))
                    proto = str(entry.get("prototype") or entry.get("signature") or entry.get("type") or "").strip()
                    e_addr_raw = entry.get("addr") if entry.get("addr") is not None else entry.get("address")
                    e_addr_str = _ida_norm_addr(e_addr_raw)
                    e_name_str = str(entry.get("name") or "")
                    if has_proto_key:
                        if e_addr_str:
                            resolved_addrs.add(e_addr_str.lower())
                            ea = _core_ida_parse_ea(e_addr_str)
                            if ea is not None:
                                resolved_addrs.add(hex(ea))
                        elif e_name_str and name_counts.get(e_name_str) == 1:
                            resolved_names.add(e_name_str)
                    if not proto:
                        continue
                    if e_addr_str:
                        by_addr[e_addr_str.lower()] = proto
                        ea = _core_ida_parse_ea(e_addr_str)
                        if ea is not None:
                            by_addr[hex(ea)] = proto
                    if e_name_str and name_counts.get(e_name_str) == 1 and not e_addr_str:
                        by_name[e_name_str] = proto
            for fn in matched_ida:
                if not isinstance(fn, dict) or (fn.get("signature") or fn.get("prototype") or fn.get("type")):
                    continue
                raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
                addr_key = _ida_norm_addr(raw_addr).lower()
                name_key = str(fn.get("name") or "")
                addr_ea = _core_ida_parse_ea(addr_key) if addr_key else None
                unique_name = bool(name_key) and name_counts.get(name_key) == 1
                if (
                    (addr_key and addr_key in failed_addrs)
                    or (addr_ea is not None and hex(addr_ea) in failed_addrs)
                    or (unique_name and name_key in failed_names)
                ):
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

        if include_comments and pairs:
            for pair in pairs:
                i_fn = pair.get("ida")
                if not isinstance(i_fn, dict) or i_fn.get("comment") is not None:
                    continue
                target_ea = str(pair.get("ida_addr") or _ida_norm_addr(i_fn.get("addr") if i_fn.get("addr") is not None else i_fn.get("address")) or "")
                if not target_ea:
                    continue
                try:
                    d_res = _ida_call_tool(
                        endpoint, "disasm",
                        {"addr": target_ea, "max_instructions": 1, "offset": 0},
                        allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
                    )
                except _IdaFailure as exc:
                    if exc.code in _IDA_FATAL_TRANSPORT_CODES:
                        raise
                    i_fn["_comment_unknown"] = True
                    continue
                except OSError:
                    i_fn["_comment_unknown"] = True
                    continue
                if (
                    not isinstance(d_res, dict)
                    or d_res.get("truncated")
                    or _core_ida_disasm_comment_hydration_incomplete(d_res.get("data"))
                ):
                    i_fn["_comment_unknown"] = True
                    continue
                cmt = _core_ida_extract_disasm_entry_comment(d_res.get("data"))
                if cmt:
                    i_fn["comment"] = cmt
        plan = _core_ida_plan_sync(
            direction, ghidra_funcs, ida_funcs, g_base_arg, i_base_arg,
            include_comments=bool(include_comments),
            include_signatures=bool(include_signatures),
            overwrite_named=bool(overwrite_named),
        )
        result = dict(plan)
        summary_out = dict(result.get("summary") or {})
        summary_out["ghidra_fetched"] = len(ghidra_funcs)
        summary_out["ida_fetched"] = len(ida_funcs)
        if ghidra_total is not None:
            summary_out["ghidra_total"] = ghidra_total
        if ida_total is not None:
            summary_out["ida_total"] = ida_total
        if ghidra_truncated:
            summary_out["ghidra_truncated"] = True
        if ida_truncated:
            summary_out["ida_truncated"] = True
        result["summary"] = summary_out
        if ghidra_truncated or ida_truncated:
            result["truncated"] = True
        if not apply:
            result["applied"] = False
            result["dry_run"] = True
            result["results"] = {
                "renames": [], "comments": [], "signatures": [],
                "applied_renames": 0, "applied_comments": 0, "applied_signatures": 0, "failed": 0,
            }
            return {"success": True, "result": result}

        rename_outcomes = []
        comment_outcomes = []
        signature_outcomes = []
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
                    try:
                        r_res = _ida_call_tool(
                            endpoint, "rename",
                            {"batch": {"func": [{"addr": op["target_addr"], "name": op["new_name"]} for op in ops_chunk], "dry_run": False, "allow_overwrite": bool(overwrite_named)}},
                            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
                            fetch_full=True,
                        )
                    except _IdaFailure as exc:
                        for op in ops_chunk:
                            rename_outcomes.append({"addr": op["target_addr"], "name": op["new_name"], "ok": False, "error": str(exc)})
                        failed += len(ops_chunk)
                        continue
                    r_data = r_res.get("data")
                    r_inner = r_data.get("result") if isinstance(r_data, dict) and isinstance(r_data.get("result"), dict) else {}
                    r_trunc = bool(r_res.get("truncated")) or (isinstance(r_data, dict) and bool(r_data.get("truncated"))) or bool(r_inner.get("truncated"))
                    mutation_truncated = mutation_truncated or r_trunc
                    r_out, r_ok, r_fail = _core_ida_tally_ida_mutations("rename", r_data, len(ops_chunk), truncated=r_trunc)
                    rename_outcomes.extend(r_out)
                    applied_renames += r_ok
                    failed += r_fail
            if plan["comments"]:
                for idx in range(0, len(plan["comments"]), chunk_size):
                    ops_chunk = plan["comments"][idx:idx + chunk_size]
                    try:
                        c_res = _ida_call_tool(
                            endpoint, "set_comments",
                            {"items": [{"addr": op["target_addr"], "comment": op["comment"]} for op in ops_chunk]},
                            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
                            fetch_full=True,
                        )
                    except _IdaFailure as exc:
                        for op in ops_chunk:
                            comment_outcomes.append({"addr": op["target_addr"], "ok": False, "error": str(exc)})
                        failed += len(ops_chunk)
                        continue
                    c_data = c_res.get("data")
                    c_inner = c_data.get("result") if isinstance(c_data, dict) and isinstance(c_data.get("result"), dict) else {}
                    c_trunc = bool(c_res.get("truncated")) or (isinstance(c_data, dict) and bool(c_data.get("truncated"))) or bool(c_inner.get("truncated"))
                    mutation_truncated = mutation_truncated or c_trunc
                    c_out, c_ok, c_fail = _core_ida_tally_ida_mutations("comment", c_data, len(ops_chunk), truncated=c_trunc)
                    comment_outcomes.extend(c_out)
                    applied_comments += c_ok
                    failed += c_fail
            if plan.get("signatures"):
                for idx in range(0, len(plan["signatures"]), chunk_size):
                    ops_chunk = plan["signatures"][idx:idx + chunk_size]
                    try:
                        s_res = _ida_call_tool(
                            endpoint, "set_type",
                            {"edits": [{"kind": "function", "addr": op["target_addr"], "signature": op["signature"]} for op in ops_chunk]},
                            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
                            fetch_full=True,
                        )
                    except _IdaFailure as exc:
                        for op in ops_chunk:
                            signature_outcomes.append({"addr": op["target_addr"], "ok": False, "error": str(exc)})
                        failed += len(ops_chunk)
                        continue
                    s_data = s_res.get("data")
                    s_inner = s_data.get("result") if isinstance(s_data, dict) and isinstance(s_data.get("result"), dict) else {}
                    s_trunc = bool(s_res.get("truncated")) or (isinstance(s_data, dict) and bool(s_data.get("truncated"))) or bool(s_inner.get("truncated"))
                    mutation_truncated = mutation_truncated or s_trunc
                    s_out, s_ok, s_fail = _core_ida_tally_ida_mutations("signature", s_data, len(ops_chunk), truncated=s_trunc)
                    signature_outcomes.extend(s_out)
                    applied_signatures += s_ok
                    failed += s_fail
        else:
            for op in plan["renames"]:
                r = safe_patch(ghidra_port, f"functions/{quote(str(op['target_addr']), safe='')}", {"name": op["new_name"]})
                ok = isinstance(r, dict) and r.get("success", True) is not False and not r.get("error")
                out_item = {"addr": op["target_addr"], "name": op["new_name"], "ok": ok}
                if ok:
                    applied_renames += 1
                else:
                    err_msg = (r.get("error") or r.get("message")) if isinstance(r, dict) else None
                    out_item["error"] = str(err_msg or "rejected")
                    failed += 1
                rename_outcomes.append(out_item)
            for op in plan["comments"]:
                r = safe_patch(ghidra_port, f"functions/{quote(str(op['target_addr']), safe='')}", {"comment": op["comment"]})
                ok = isinstance(r, dict) and r.get("success", True) is not False and not r.get("error")
                out_item = {"addr": op["target_addr"], "ok": ok}
                if ok:
                    applied_comments += 1
                else:
                    err_msg = (r.get("error") or r.get("message")) if isinstance(r, dict) else None
                    out_item["error"] = str(err_msg or "rejected")
                    failed += 1
                comment_outcomes.append(out_item)
            for op in (plan.get("signatures") or []):
                r = safe_patch(ghidra_port, f"functions/{quote(str(op['target_addr']), safe='')}", {"signature": op["signature"]})
                ok = isinstance(r, dict) and r.get("success", True) is not False and not r.get("error")
                out_item = {"addr": op["target_addr"], "signature": op["signature"], "ok": ok}
                if ok:
                    applied_signatures += 1
                else:
                    err_msg = (r.get("error") or r.get("message")) if isinstance(r, dict) else None
                    out_item["error"] = str(err_msg or "rejected")
                    failed += 1
                signature_outcomes.append(out_item)
        result["applied"] = True
        result["dry_run"] = False
        result["results"] = {
            "renames": rename_outcomes,
            "comments": comment_outcomes,
            "signatures": signature_outcomes,
            "applied_renames": applied_renames,
            "applied_comments": applied_comments,
            "applied_signatures": applied_signatures,
            "failed": failed,
        }
        if mutation_truncated:
            result["results"]["truncated"] = True
        return {"success": True, "result": result}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_call(tool: str, tool_arguments: IdaArguments | None = None,
             fetch_full: bool = False, timeout: int | None = None,
             ida_port: int | None = None, ida_url: str = "") -> dict:
    """Call an ida-pro-mcp tool by name with JSON arguments.

    Args:
        tool: The ida-pro-mcp tool name to invoke (for example 'lookup_funcs')
        tool_arguments: JSON object string of arguments for that tool
        fetch_full: Fetch /output/<uuid>.json if truncated at 50k chars
        timeout: Optional request timeout in seconds (default: 30)
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL

    Returns:
        dict: The tool payload and truncation metadata
    """
    if not tool:
        return _ida_error("tool is required", code="IDA_ERROR")
    try:
        endpoint, settings = _ida_select_endpoint(ida_port, ida_url)
        try:
            parsed_args = _x64dbg_parse_arguments(tool_arguments)
        except _X64dbgFailure as exc:
            return _ida_error(str(exc), code="IDA_ERROR")
        if timeout is None:
            eff_timeout = _IDA_READ_TIMEOUT
        elif isinstance(timeout, bool):
            return _ida_error(f"Invalid timeout {timeout!r}.", code="IDA_ERROR")
        else:
            try:
                eff_timeout = float(timeout)
            except (TypeError, ValueError):
                return _ida_error(f"Invalid timeout {timeout!r}.", code="IDA_ERROR")
            if not math.isfinite(eff_timeout) or eff_timeout <= 0:
                return _ida_error(f"Invalid timeout {timeout!r}; expected > 0.", code="IDA_ERROR")
        res = _ida_call_tool(
            endpoint, tool, parsed_args,
            allow_remote=settings["allow_remote"],
            allow_unsafe=settings["allow_unsafe"],
            fetch_full=fetch_full,
            timeout=eff_timeout,
        )
        return {"success": True, "result": res}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


# ================= IDA Pro persistent exports & resources =================

_IDA_DIGEST_RE = re.compile(r"\A[0-9a-f]{12}\Z")
_IDA_JOBS: Dict[str, dict] = {}
_IDA_JOBS_LOCK = Lock()


def _ida_export_root() -> str:
    base = (os.environ.get("GHYDRA_STATE_DIR") or "").strip() or os.path.join(
        os.path.expanduser("~"), ".ghydra"
    )
    return os.path.join(base, "ida")


def _ida_atomic_write_text(dest: str, filename: str, content: str) -> None:
    target = os.path.join(dest, filename)
    if os.path.islink(target):
        raise _IdaFailure(f"Refusing to overwrite symlink {target}.", "IDA_ERROR")
    root_real = os.path.realpath(dest)
    target_real = os.path.realpath(target)
    if not (target_real == root_real or target_real.startswith(root_real + os.sep)):
        raise _IdaFailure(f"Refusing write outside IDA export root: {filename!r}.", "IDA_ERROR")
    tmp = os.path.join(dest, f".{os.path.basename(filename)}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp, target)
    except OSError:
        try:
            if os.path.lexists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise


def _ida_export_digest(binary_path: str, *, md5: str = "",
                       idb_path: str = "", image_base: Any = None) -> str:
    clean_md5 = _core_ida_is_valid_md5(md5)
    norm_idb = _core_ida_normalize_binary_path(idb_path) if idb_path else ""
    b_space, b_ea = (
        _core_ida_parse_ea_with_space(image_base)
        if image_base not in (None, "")
        else (None, None)
    )
    has_scope = bool(norm_idb) or (b_ea is not None) or (b_space is not None)
    scope_sp = "" if (b_space is None or b_space.lower() == "ram") else b_space.lower()
    scope_ea = "" if b_ea is None else hex(b_ea)
    if clean_md5:
        key_text = f"{clean_md5}|{norm_idb}|{scope_sp}|{scope_ea}" if has_scope else clean_md5
        return hashlib.sha256(key_text.encode("utf-8")).hexdigest()[:12]
    path = os.path.abspath(os.path.expanduser(str(binary_path or "")))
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


def _ida_safe_slug(name: str, addr: str = "") -> str:
    return _core_ida_safe_function_slug(name, addr)


def _ida_index_records(directory: str) -> list:
    raw_path = os.path.join(directory, "index.jsonl")
    root_real = os.path.realpath(directory)
    target_real = os.path.realpath(raw_path)
    if os.path.islink(raw_path) or not (target_real == root_real or target_real.startswith(root_real + os.sep)):
        return []
    try:
        with open(target_real, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines(keepends=True)
    except OSError:
        return []
    records = []
    for line in lines:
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


def _ida_read_export_meta(directory: str) -> dict:
    raw_path = os.path.join(directory, ".ghydra.json")
    root_real = os.path.realpath(directory)
    target_real = os.path.realpath(raw_path)
    if os.path.islink(raw_path) or not (target_real == root_real or target_real.startswith(root_real + os.sep)):
        return {}
    try:
        with open(target_real, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _ida_export_state(directory: str) -> Optional[dict]:
    if not os.path.isdir(directory) or os.path.islink(directory):
        return None
    if os.path.lexists(os.path.join(directory, ".streaming")):
        return None
    meta = _ida_read_export_meta(directory)
    if not meta:
        return None
    records = _ida_index_records(directory)
    if not records:
        return None
    filtered = bool(meta.get("filtered"))
    max_fns = meta.get("max_functions")
    complete = bool(meta.get("complete")) if "complete" in meta else (bool(meta) and not filtered and max_fns is None)
    all_asm_written = bool(records) and all(
        isinstance(r, dict)
        and bool(r.get("file_asm"))
        and not bool(r.get("asm_truncated"))
        and _ida_is_contained_export_file(directory, r.get("file_asm"))
        for r in records
    )
    all_c_written = bool(records) and all(
        isinstance(r, dict)
        and bool(r.get("file_c"))
        and not bool(r.get("c_truncated"))
        and _ida_is_contained_export_file(directory, r.get("file_c"))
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
        "dir": directory,
        "digest": os.path.basename(directory),
        "binary": meta.get("binary") or "",
        "mtime": meta.get("mtime"),
        "size": meta.get("size"),
        "md5": meta.get("md5") or "",
        "idb_path": meta.get("idb_path") or "",
        "image_base": meta.get("image_base"),
        "backend": meta.get("backend") or "mcp",
        "functions": len(records),
        "failed": int(meta.get("failed") or 0),
        "filtered": filtered,
        "max_functions": max_fns,
        "total_functions": meta.get("total_functions"),
        "complete": complete,
        "c_complete": c_complete,
        "include_disasm": include_disasm,
        "names": [str(r.get("name") or r.get("addr") or "") for r in records],
        "addrs": [str(r.get("addr") or "") for r in records if isinstance(r, dict) and r.get("addr")],
    }


def _ida_export_matches(state: dict, binary: str, *, md5: str = "") -> bool:
    req_md5 = _core_ida_is_valid_md5(md5)
    rec_md5 = _core_ida_is_valid_md5(state.get("md5"))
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


def _ida_list_exports() -> list:
    root = _ida_export_root()
    if not os.path.isdir(root):
        return []
    exports = []
    for name in sorted(os.listdir(root)):
        if not _IDA_DIGEST_RE.match(name):
            continue
        directory = os.path.join(root, name)
        if os.path.islink(directory) or not os.path.isdir(directory):
            continue
        streaming = os.path.isfile(os.path.join(directory, ".streaming"))
        records = _ida_index_records(directory)
        if not records and not streaming:
            continue
        meta = _ida_read_export_meta(directory)
        exports.append({
            "digest": name,
            "dir": directory,
            "binary": meta.get("binary") or "",
            "md5": meta.get("md5") or "",
            "backend": meta.get("backend") or "mcp",
            "functions": len(records),
            "failed": int(meta.get("failed") or 0),
            "filtered": bool(meta.get("filtered")),
            "streaming": streaming,
        })
    return exports


def _ida_export_dir_for(directory_or_digest: str) -> str:
    raw = str(directory_or_digest or "").strip()
    if not raw:
        raise _IdaFailure("Export digest or directory path is required.", "IDA_NOT_FOUND")
    if _IDA_DIGEST_RE.match(raw):
        root = _ida_export_root()
        candidate = os.path.join(root, raw)
        if os.path.islink(candidate) or not os.path.isdir(candidate):
            raise _IdaFailure(f"IDA export {raw!r} was not found.", "IDA_NOT_FOUND")
        root_real = os.path.realpath(root)
        cand_real = os.path.realpath(candidate)
        if not (cand_real == root_real or cand_real.startswith(root_real + os.sep)):
            raise _IdaFailure(f"Refusing export directory outside root: {raw!r}.", "IDA_ERROR")
        return candidate
    candidate = os.path.abspath(os.path.expanduser(raw))
    if os.path.isdir(candidate):
        return candidate
    raise _IdaFailure(f"IDA export {raw!r} does not exist.", "IDA_NOT_FOUND")


def _ida_format_disasm_lines(payload: Any) -> list:
    if not isinstance(payload, dict):
        return []
    asm_obj = payload.get("asm")
    raw_lines = (
        asm_obj.get("lines")
        if isinstance(asm_obj, dict) and asm_obj.get("lines") is not None
        else payload.get("lines")
    )
    if not isinstance(raw_lines, list):
        return []
    out = []
    for entry in raw_lines:
        if isinstance(entry, str):
            out.append(entry)
            continue
        if not isinstance(entry, dict):
            continue
        label = str(entry.get("label") or "").strip()
        if label:
            out.append(f"{label}:")
        ea = _ida_norm_addr(entry.get("addr"))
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
            out.append(line)
    return out


def _ida_safe_export_read(directory: str, filename: str, max_bytes: int = 0) -> tuple[str, bool]:
    root_real = os.path.realpath(directory)
    target_real = os.path.realpath(os.path.join(root_real, filename))
    if not (target_real == root_real or target_real.startswith(root_real + os.sep)):
        raise _IdaFailure(f"Refusing path outside IDA export root: {filename!r}.", "IDA_ERROR")
    if not os.path.isfile(target_real):
        raise _IdaFailure(f"Export file {filename!r} is missing.", "IDA_NOT_FOUND")
    with open(target_real, "rb") as handle:
        raw = handle.read(max_bytes + 1) if max_bytes else handle.read()
    truncated = bool(max_bytes and len(raw) > max_bytes)
    chunk = raw[:max_bytes] if max_bytes and truncated else raw
    return chunk.decode("utf-8", errors="replace"), truncated


def _ida_collect_mcp_export_functions(endpoint: str, settings: dict, wanted: list, max_functions: int, *, max_pages: Optional[int] = None) -> tuple[list, Optional[int], bool]:
    if isinstance(max_functions, bool):
        raise _IdaFailure(f"Invalid max_functions {max_functions!r}.", "IDA_ERROR")
    raw_limit = int(max_functions)
    limit = None if raw_limit < 0 else raw_limit
    wanted_set = set(wanted)
    wanted_lower = {w.lower() for w in wanted}
    selected = []
    seen_keys = set()
    wanted_ea_by_target = {}
    for w in wanted:
        w_low = str(w).lower()
        wanted_ea_by_target[w] = (
            _core_ida_parse_ea(w) if (w_low.startswith("0x") or ":" in str(w)) else None
        )
    wanted_eas = {ea for ea in wanted_ea_by_target.values() if ea is not None}
    all_wanted_are_eas = bool(wanted) and all(wanted_ea_by_target[w] is not None for w in wanted)

    matched_targets = set()
    exact_matched_targets = set()
    total_functions = None
    offset = 0
    has_more = False
    page_cap = max(1, int(max_pages)) if max_pages is not None else max(1000, (limit or 1000) + 100)

    def _fn_key(fn: dict) -> str:
        raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
        addr = _ida_norm_addr(raw_addr).lower()
        return addr or str(fn.get("name") or "").strip().lower()

    def _matches(fn: dict) -> bool:
        if not wanted_set:
            return True
        name = str(fn.get("name") or "").strip()
        raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
        addr = _ida_norm_addr(raw_addr)
        if (
            name in wanted_set
            or name.lower() in wanted_lower
            or addr in wanted_set
            or addr.lower() in wanted_lower
        ):
            return True
        if addr and wanted_eas:
            fn_ea = _core_ida_parse_ea(addr)
            if fn_ea is not None and fn_ea in wanted_eas:
                return True
        return False

    for _page in range(page_cap):
        if limit == 0:
            break
        if wanted_set:
            page_count = max(limit or 500, 500)
        elif limit is None:
            page_count = 1000
        else:
            page_count = min(max(limit - len(selected), 1), 1000)
        fn_res = _ida_call_tool(
            endpoint, "list_funcs",
            {"queries": {"offset": offset, "count": page_count, "filter": ""}},
            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
            fetch_full=True,
        )
        fn_page = _core_ida_normalize_page_payload(fn_res.get("data"), item_key="data")
        if fn_page.get("error"):
            err = str(fn_page["error"])
            raise _IdaFailure(err, _ida_classify(err))
        if fn_res.get("truncated") or fn_page.get("truncated"):
            raise _IdaFailure(
                "IDA list_funcs page was truncated and full listing could not be fetched.",
                "IDA_TRUNCATED",
            )
        fn_cursor = fn_page.get("cursor")
        cursor_done = isinstance(fn_cursor, dict) and fn_cursor.get("done") is True
        if isinstance(fn_cursor, dict) and fn_cursor.get("cancelled") is True:
            raise _IdaFailure(
                "IDA list_funcs returned an incomplete or cancelled cursor.",
                "IDA_TRUNCATED",
            )
        nxt_int = _core_ida_next_disasm_offset(fn_page, offset)
        if nxt_int is None and _core_ida_cursor_incomplete(fn_page, offset):
            raise _IdaFailure(
                "IDA list_funcs returned an incomplete or cancelled cursor.",
                "IDA_TRUNCATED",
            )
        fn_items = fn_page.get("data") if isinstance(fn_page.get("data"), list) else []
        raw_total = fn_page.get("total") if isinstance(fn_page, dict) else None
        if total_functions is None and isinstance(raw_total, int) and not isinstance(raw_total, bool):
            total_functions = int(raw_total)

        for fn in fn_items:
            if not isinstance(fn, dict) or not _matches(fn):
                continue
            key = _fn_key(fn)
            if key and key in seen_keys:
                continue
            if key:
                seen_keys.add(key)
            selected.append(fn)
            name = str(fn.get("name") or "").strip()
            raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
            addr = _ida_norm_addr(raw_addr)
            fn_ea = _core_ida_parse_ea(addr) if addr else None
            if name:
                matched_targets.add(name.lower())
            if addr:
                matched_targets.add(addr.lower())
            if wanted_set:
                for w in wanted:
                    w_ea = wanted_ea_by_target[w]
                    if (
                        name == w
                        or (addr and addr.lower() == str(w).lower())
                        or (w_ea is not None and fn_ea is not None and fn_ea == w_ea)
                    ):
                        exact_matched_targets.add(w)
            elif limit is not None and len(selected) >= limit:
                break

        if not wanted_set and limit is not None and len(selected) >= limit:
            has_more = (nxt_int is not None) or (total_functions is not None and len(selected) < total_functions)
            break
        if all_wanted_are_eas and wanted_set.issubset(exact_matched_targets):
            break
        if nxt_int is not None and not fn_items:
            raise _IdaFailure(
                "IDA list_funcs returned an empty page before reaching the next offset.",
                "IDA_TRUNCATED",
            )
        if nxt_int is None:
            if not cursor_done and total_functions is not None and fn_items and (offset + len(fn_items)) < total_functions:
                offset += len(fn_items)
                continue
            has_more = False
            break
        offset = nxt_int
    else:
        if not wanted_set:
            raise _IdaFailure(
                f"IDA list_funcs exceeded {page_cap} pages before reaching requested max_functions={raw_limit}.",
                "IDA_ERROR",
            )
        has_more = True

    if wanted_set and not wanted_set.issubset(exact_matched_targets):
        for target in wanted:
            if target in exact_matched_targets:
                continue
            try:
                res = _ida_call_tool(
                    endpoint, "lookup_funcs", {"queries": target},
                    allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
                    fetch_full=True,
                )
            except _IdaFailure as exc:
                if exc.code == "IDA_NOT_FOUND":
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
    selected = _core_ida_select_filtered_functions(selected, wanted, eff_limit) if wanted_set else selected[:eff_limit]
    if limit == 0 or wanted_set:
        complete = False
    elif total_functions is not None:
        complete = len(selected) >= total_functions
    elif limit is None:
        complete = not has_more
    else:
        complete = (not has_more) and len(selected) < limit
    return selected, total_functions, complete


def _ida_pid_alive(pid: int) -> bool:
    if isinstance(pid, bool):
        return False
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_int <= 0:
        return False
    if pid_int == os.getpid():
        return True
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
            if err_code == 5:
                return True
            if err_code == 87:
                return False
        except Exception:
            pass
        try:
            proc = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid_int}", "/NH"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=2, check=False,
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
        with open(f"/proc/{pid_int}/stat", "r", encoding="utf-8", errors="replace") as sf:
            stat_text = sf.read()
        rparen = stat_text.rfind(")")
        if rparen != -1:
            tail = stat_text[rparen + 1:].lstrip()
            if tail.startswith("Z"):
                return False
    except OSError:
        pass
    return True


@contextmanager
def _ida_export_marker_lock(dest: str):
    """Serialize ``dest/.streaming`` claim, stale takeover, and release across threads and processes."""
    os.makedirs(dest, exist_ok=True)
    lock_path = os.path.join(dest, ".streaming.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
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
            raise _IdaFailure(f"An IDA export is already in progress for {dest}.", "IDA_BUSY") from None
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


def _ida_claim_export_marker(dest: str, job_id: str = "") -> tuple[str, str]:
    """Atomically claim ``dest/.streaming`` or reclaim an orphaned dead-PID marker."""
    os.makedirs(dest, exist_ok=True)
    marker = os.path.join(dest, ".streaming")
    token = uuid.uuid4().hex
    with _ida_export_marker_lock(dest):
        for _attempt in range(2):
            try:
                fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            except FileExistsError:
                dangling_link = os.path.islink(marker) and not os.path.exists(marker)
                if dangling_link:
                    try:
                        os.unlink(marker)
                    except OSError:
                        pass
                    continue
                owner_pid = None
                worker_pid = None
                empty_stale = False
                if not os.path.islink(marker):
                    try:
                        with open(marker, "r", encoding="utf-8") as handle:
                            raw_text = handle.read()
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
                owner_dead = owner_pid is not None and owner_pid != os.getpid() and not _ida_pid_alive(owner_pid)
                worker_alive = worker_pid is not None and (worker_pid == os.getpid() or _ida_pid_alive(worker_pid))
                if (empty_stale and os.path.exists(marker)) or (owner_dead and not worker_alive):
                    try:
                        os.remove(marker)
                    except OSError:
                        pass
                    continue
                raise _IdaFailure(f"An IDA export is already in progress for {dest}.", "IDA_BUSY") from None
            payload_bytes = (
                json.dumps({
                    "pid": os.getpid(), "token": token, "job_id": job_id, "started_at": time.time(),
                }) + "\n"
            ).encode("utf-8")
            try:
                view = memoryview(payload_bytes)
                written = 0
                while written < len(payload_bytes):
                    n_written = os.write(fd, view[written:])
                    if n_written <= 0:
                        raise OSError("short write on .streaming marker")
                    written += n_written
            finally:
                os.close(fd)
            return marker, token
    raise _IdaFailure(f"An IDA export is already in progress for {dest}.", "IDA_BUSY")


def _ida_update_export_marker_worker(marker: str, token: str, worker_pid: int) -> None:
    """Record *worker_pid* inside ``marker`` when *token* still owns the claim."""
    parent = os.path.dirname(marker)
    if not parent or not os.path.isdir(parent):
        return
    with _ida_export_marker_lock(parent):
        try:
            with open(marker, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError):
            return
        if isinstance(raw, dict) and raw.get("token") == token:
            raw["worker_pid"] = int(worker_pid)
            tmp_marker = marker + f".tmp.{os.getpid()}.{uuid.uuid4().hex}"
            try:
                with open(tmp_marker, "w", encoding="utf-8") as handle:
                    json.dump(raw, handle)
                    handle.write("\n")
                os.replace(tmp_marker, marker)
            except OSError:
                try:
                    if os.path.lexists(tmp_marker):
                        os.remove(tmp_marker)
                except OSError:
                    pass


def _ida_run_idalib_subprocess(cmd: list, dest: str, marker: str, claim_token: str, *, timeout: int = 600) -> subprocess.CompletedProcess:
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
            _ida_update_export_marker_worker(marker, claim_token, int(proc.pid))
        stdout, stderr = proc.communicate(timeout=timeout)
    except BaseException:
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
        raise
    return subprocess.CompletedProcess(cmd, int(proc.returncode or 0), stdout, stderr)


def _ida_release_export_marker(marker: str, token: str) -> None:
    """Remove ``marker`` only if this owner's claim token still matches."""
    parent = os.path.dirname(marker)
    if not parent or not os.path.isdir(parent):
        return
    try:
        with _ida_export_marker_lock(parent):
            try:
                with open(marker, "r", encoding="utf-8") as handle:
                    raw = json.load(handle)
            except (OSError, ValueError):
                return
            if isinstance(raw, dict) and raw.get("token") == token:
                try:
                    os.remove(marker)
                except OSError:
                    pass
    except (_IdaFailure, OSError):
        pass


def _ida_invalidate_export_bundle(dest: str, *, attempt_files=()) -> None:
    """Remove export-owned artifacts before overwriting; never touch unowned files.

    Cleanup is restricted to artifacts listed by the previous ``index.jsonl``,
    files created by the current attempt (*attempt_files* / the idalib worker's
    ``.ghydra_attempt`` manifest), and the bundle's own sidecars. A ``README.md``
    is only removed when the directory actually held an export.
    """
    root_real = os.path.realpath(dest)
    owned = _ida_export_dir_owned(dest)
    rels = []
    for rec in _ida_index_records(dest):
        for key in ("file_c", "file_asm"):
            rel = rec.get(key)
            if rel:
                rels.append(str(rel))
    rels.extend(str(rel) for rel in attempt_files if rel)
    for rel in rels:
        safe_cand = _ida_safe_lexical_export_entry(dest, rel)
        if safe_cand is None:
            continue
        if os.path.islink(safe_cand):
            try:
                os.unlink(safe_cand)
            except OSError:
                pass
            continue
        candidate = os.path.realpath(safe_cand)
        if candidate.startswith(root_real + os.sep) and os.path.isfile(candidate):
            try:
                os.remove(candidate)
            except OSError:
                pass
    for name in ("index.jsonl", ".ghydra.json", "README.md", ".idalib_meta.json", ".idalib_md5", ".ghydra_attempt"):
        if name == "README.md" and not owned:
            continue
        path = os.path.join(dest, name)
        if os.path.islink(path) or os.path.isfile(path):
            try:
                os.unlink(path)
            except OSError:
                pass


#: Persistent sidecars whose presence marks a directory as a previous IDA export.
_IDA_EXPORT_OWNERSHIP_MARKERS = ("index.jsonl", ".ghydra.json", ".idalib_meta.json", ".idalib_md5", ".ghydra_attempt")


def _ida_export_dir_owned(dest: str) -> bool:
    """True when *dest* holds persistent evidence of a previous IDA export."""
    return any(os.path.exists(os.path.join(dest, name)) for name in _IDA_EXPORT_OWNERSHIP_MARKERS)


def _ida_guard_unowned_export_dir(dest: str, *, force: bool = False) -> None:
    """Refuse to export into a directory holding unowned user files.

    A directory that never held an IDA export may be the user's working
    directory; exporting into it must not delete or overwrite what is already
    there. ``force=True`` proceeds alongside the files (slug allocation avoids
    every existing name, and an unowned README.md is preserved) but never
    removes them.
    """
    if force or not os.path.isdir(dest) or _ida_export_dir_owned(dest):
        return
    if os.path.lexists(os.path.join(dest, ".streaming")):
        return
    try:
        stray = sorted(
            entry for entry in os.listdir(dest)
            if (entry.lower().endswith((".c", ".asm")) or entry.lower() == "readme.md")
            and (os.path.isfile(os.path.join(dest, entry)) or os.path.islink(os.path.join(dest, entry)))
        )
    except OSError:
        return
    if stray:
        shown = ", ".join(stray[:5]) + (" ..." if len(stray) > 5 else "")
        raise _IdaFailure(
            f"Refusing to export into {dest}: the directory holds unowned files ({shown}). "
            "Use an empty directory or an existing IDA export directory, or pass force=True "
            "to export alongside them without overwriting.",
            "IDA_ERROR",
        )


def _ida_preserve_unowned_readme(dest: str) -> None:
    """Move an unowned user ``README.md`` aside before the bundle publishes its own."""
    if not os.path.isdir(dest) or _ida_export_dir_owned(dest):
        return
    readme = None
    try:
        for entry in sorted(os.listdir(dest)):
            if entry.lower() == "readme.md":
                cand = os.path.join(dest, entry)
                if os.path.isfile(cand) or os.path.islink(cand):
                    readme = cand
                    break
    except OSError:
        return
    if readme is None:
        return
    target = os.path.join(dest, "README.md.user")
    counter = 2
    while os.path.exists(target) or os.path.islink(target):
        target = os.path.join(dest, f"README.md.user-{counter}")
        counter += 1
    try:
        os.rename(readme, target)
    except OSError as exc:
        raise _IdaFailure(
            f"Refusing to export into {dest}: could not preserve the unowned README.md ({exc}).",
            "IDA_ERROR",
        ) from exc


def _ida_read_attempt_manifest(dest: str) -> list:
    """Filenames recorded by a crashed idalib worker's ``.ghydra_attempt`` manifest."""
    try:
        with open(os.path.join(dest, ".ghydra_attempt"), "r", encoding="utf-8") as mf:
            raw = mf.read()
    except OSError:
        return []
    return [line.strip() for line in raw.splitlines() if line.strip()]


def _ida_run_mcp_export(endpoint: str, settings: dict, dest: str, source_binary: str,
                        md5: str, wanted: list, max_functions: int,
                        include_disasm: bool, *, marker_claimed: bool = False,
                        idb_identity: str = "", image_base: Any = None) -> tuple[int, int]:
    selected, total_functions, complete = _ida_collect_mcp_export_functions(
        endpoint, settings, wanted, max_functions
    )
    marker, claim_token = ("", "") if marker_claimed else _ida_claim_export_marker(dest)
    records = []
    attempt_files = []
    failed = 0
    seen_slugs = set()
    batch_map: Dict[str, dict] = {}
    batch_addrs = [
        addr_str
        for fn in selected
        for addr_str in (_ida_norm_addr(fn.get("addr") if fn.get("addr") is not None else fn.get("address")),)
        if addr_str
    ]
    try:
        _ida_preserve_unowned_readme(dest)
        _ida_invalidate_export_bundle(dest)
        try:
            seen_slugs.update(_core_ida_existing_export_stems(os.listdir(dest)))
        except OSError:
            pass
        for idx in range(0, len(batch_addrs), 20):
            chunk = batch_addrs[idx:idx + 20]
            try:
                bres = _ida_call_tool(
                    endpoint, "export_funcs", {"addrs": chunk, "format": "json"},
                    allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
                    fetch_full=True, timeout=120.0,
                )
            except _IdaFailure as exc:
                if exc.code in _IDA_FATAL_TRANSPORT_CODES:
                    raise
                break
            bdata = bres.get("data") if isinstance(bres.get("data"), dict) else {}
            if (
                bres.get("truncated")
                or bdata.get("truncated")
                or bdata.get("error")
                or _core_ida_cursor_incomplete(bdata, 0)
                or _core_ida_next_disasm_offset(bdata, 0) is not None
            ):
                continue
            for entry in (bdata.get("functions") or []):
                raw_e_addr = entry.get("addr") if isinstance(entry, dict) else None
                if raw_e_addr in (None, "") and isinstance(entry, dict):
                    raw_e_addr = entry.get("address")
                if (
                    not isinstance(entry, dict)
                    or raw_e_addr in (None, "")
                    or entry.get("truncated")
                    or entry.get("c_truncated")
                    or entry.get("asm_truncated")
                    or _core_ida_cursor_incomplete(entry, 0)
                    or _core_ida_next_disasm_offset(entry, 0) is not None
                ):
                    continue
                asm_entry = entry.get("asm")
                if isinstance(asm_entry, dict) and (
                    asm_entry.get("error")
                    or asm_entry.get("truncated")
                    or _core_ida_cursor_incomplete(asm_entry, 0)
                    or _core_ida_next_disasm_offset(asm_entry, 0) is not None
                ):
                    continue
                e_str = _ida_norm_addr(raw_e_addr)
                if not e_str:
                    continue
                batch_map[e_str.lower()] = entry
                e_ea = _core_ida_parse_ea(e_str)
                if e_ea is not None:
                    batch_map[hex(e_ea)] = entry

        for fn in selected:
            raw_addr = fn.get("addr") if fn.get("addr") is not None else fn.get("address")
            addr = _ida_norm_addr(raw_addr)
            name = str(fn.get("name") or addr)
            slug = _core_ida_allocate_unique_slug(name, addr, seen_slugs)
            fn_failed = False
            c_truncated = False
            fn_ea = _core_ida_parse_ea(addr) if addr else None
            batched = batch_map.get(addr.lower()) or (batch_map.get(hex(fn_ea)) if fn_ea is not None else None)
            file_c = f"{slug}.c"
            batched_code = str(batched.get("code") or "") if (batched is not None and not batched.get("error")) else ""
            if batched_code:
                _ida_atomic_write_text(dest, file_c, batched_code + ("\n" if not batched_code.endswith("\n") else ""))
                attempt_files.append(file_c)
            else:
                try:
                    c_chunks = []
                    c_offset = 0
                    for _cp in range(50):
                        dec = _ida_call_tool(
                            endpoint, "decompile",
                            {"addr": addr, "include_addresses": True, "max_lines": 5000, "offset": c_offset},
                            allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
                            fetch_full=True,
                        )
                        if dec.get("truncated"):
                            raise _IdaFailure(
                                f"IDA decompile output for {addr} was truncated and could not be fetched in full.",
                                "IDA_TRUNCATED",
                            )
                        dec_data = dec.get("data") if isinstance(dec.get("data"), dict) else {}
                        if dec_data.get("error"):
                            raise _IdaFailure(str(dec_data["error"]), _ida_classify(str(dec_data["error"])))
                        dec_cursor = dec_data.get("cursor")
                        c_done = isinstance(dec_cursor, dict) and dec_cursor.get("done") is True
                        c_cancelled = isinstance(dec_cursor, dict) and dec_cursor.get("cancelled") is True
                        nxt_c = _core_ida_next_disasm_offset(dec_data, c_offset)
                        c_incomplete = _core_ida_cursor_incomplete(dec_data, c_offset)
                        if dec_data.get("truncated") and nxt_c is None and not c_done:
                            raise _IdaFailure(
                                f"IDA decompile output for {addr} was truncated and could not be fetched in full.",
                                "IDA_TRUNCATED",
                            )
                        c_piece = str(dec_data.get("code") or "")
                        if c_piece:
                            c_chunks.append(c_piece)
                        if c_cancelled:
                            c_truncated = True
                            break
                        if nxt_c is None:
                            if c_incomplete:
                                c_truncated = True
                            break
                        c_offset = nxt_c
                    else:
                        c_truncated = True
                    code = "\n".join(c_chunks)
                    if code:
                        _ida_atomic_write_text(dest, file_c, code + ("\n" if not code.endswith("\n") else ""))
                        attempt_files.append(file_c)
                    else:
                        file_c = None
                        fn_failed = True
                except _IdaFailure as exc:
                    if exc.code == "IDA_TRUNCATED" or exc.code in _IDA_FATAL_TRANSPORT_CODES:
                        raise
                    file_c = None
                    fn_failed = True
            if c_truncated:
                fn_failed = True
            file_asm = None
            asm_truncated = False
            if include_disasm:
                batched_asm_used = False
                if batched is not None and not batched.get("error") and batched.get("asm"):
                    raw_asm = batched.get("asm")
                    if isinstance(raw_asm, str):
                        asm_text = raw_asm if raw_asm.endswith("\n") else raw_asm + "\n"
                    else:
                        lines = _ida_format_disasm_lines(raw_asm if isinstance(raw_asm, dict) else {"lines": raw_asm})
                        asm_text = ("\n".join(lines) + "\n") if lines else ""
                    if asm_text:
                        file_asm = f"{slug}.asm"
                        _ida_atomic_write_text(dest, file_asm, asm_text)
                        attempt_files.append(file_asm)
                        batched_asm_used = True
                if not batched_asm_used:
                    try:
                        all_lines = []
                        asm_offset = 0
                        for _ap in range(50):
                            dis = _ida_call_tool(
                                endpoint, "disasm",
                                {"addr": addr, "max_instructions": 5000, "offset": asm_offset},
                                allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
                                fetch_full=True,
                            )
                            dis_data = dis.get("data") if isinstance(dis.get("data"), dict) else {}
                            asm_obj = dis_data.get("asm") if isinstance(dis_data.get("asm"), dict) else {}
                            if dis_data.get("error") or asm_obj.get("error"):
                                err = str(dis_data.get("error") or asm_obj.get("error"))
                                raise _IdaFailure(err, _ida_classify(err))
                            dis_cursor = dis_data.get("cursor")
                            asm_cursor = asm_obj.get("cursor")
                            dis_done = (
                                (isinstance(dis_cursor, dict) and dis_cursor.get("done") is True)
                                or (isinstance(asm_cursor, dict) and asm_cursor.get("done") is True)
                            )
                            dis_cancelled = (
                                (isinstance(dis_cursor, dict) and dis_cursor.get("cancelled") is True)
                                or (isinstance(asm_cursor, dict) and asm_cursor.get("cancelled") is True)
                            )
                            nxt = _core_ida_next_disasm_offset(dis_data, asm_offset)
                            dis_incomplete = _core_ida_cursor_incomplete(dis_data, asm_offset)
                            if dis.get("truncated") or (
                                (dis_data.get("truncated") or asm_obj.get("truncated")) and nxt is None and not dis_done
                            ):
                                raise _IdaFailure(
                                    f"IDA disasm output for {addr} was truncated and could not be fetched in full.",
                                    "IDA_TRUNCATED",
                                )
                            lines = _ida_format_disasm_lines(dis_data)
                            if lines:
                                all_lines.extend(lines)
                            if dis_cancelled:
                                asm_truncated = True
                                break
                            if nxt is None:
                                if dis_incomplete:
                                    asm_truncated = True
                                break
                            asm_offset = nxt
                        else:
                            asm_truncated = True
                        if all_lines:
                            file_asm = f"{slug}.asm"
                            _ida_atomic_write_text(dest, file_asm, "\n".join(all_lines) + "\n")
                            attempt_files.append(file_asm)
                    except _IdaFailure as exc:
                        if exc.code == "IDA_TRUNCATED" or exc.code in _IDA_FATAL_TRANSPORT_CODES:
                            raise
                        file_asm = None
                if file_asm is None or asm_truncated:
                    fn_failed = True
            if fn_failed:
                failed += 1
            rec = {
                "addr": addr, "name": name, "slug": slug,
                "file_c": file_c, "file_asm": file_asm,
            }
            if c_truncated:
                rec["c_truncated"] = True
            if asm_truncated:
                rec["asm_truncated"] = True
            records.append(rec)
        actual_disasm = bool(include_disasm) and bool(records) and all(
            bool(r.get("file_asm"))
            and not bool(r.get("asm_truncated"))
            and _ida_is_contained_export_file(dest, r.get("file_asm"))
            for r in records
        )
        actual_c = bool(records) and all(
            bool(r.get("file_c"))
            and not bool(r.get("c_truncated"))
            and _ida_is_contained_export_file(dest, r.get("file_c"))
            for r in records
        )
        _ida_atomic_write_text(dest, "index.jsonl", "".join(json.dumps(rec) + "\n" for rec in records))
        readme_text = _core_ida_render_export_readme(source_binary, md5, "mcp", records, failed)
        _ida_atomic_write_text(dest, "README.md", readme_text)
        meta_doc = {
            "binary": os.path.abspath(str(source_binary or "")),
            "md5": md5,
            "idb_path": idb_identity,
            "image_base": image_base,
            "backend": "mcp",
            "created": time.time(),
            "failed": failed,
            "filtered": bool(wanted),
            "max_functions": int(max_functions),
            "total_functions": total_functions,
            "complete": complete,
            "c_complete": actual_c,
            "include_disasm": actual_disasm,
        }
        try:
            meta_doc["mtime"] = os.path.getmtime(meta_doc["binary"])
            meta_doc["size"] = os.path.getsize(meta_doc["binary"])
        except OSError:
            pass
        _ida_atomic_write_text(dest, ".ghydra.json", json.dumps(meta_doc, indent=2))
    except BaseException:
        _ida_invalidate_export_bundle(dest, attempt_files=attempt_files)
        raise
    finally:
        if not marker_claimed:
            _ida_release_export_marker(marker, claim_token)
    return len(records), failed


def _ida_run_idalib_export(target: str, dest: str, wanted: list, max_functions: int,
                           include_disasm: bool, *, marker_claimed: bool = False,
                           claim_token: str = "", idb_identity: str = "") -> tuple[int, int]:
    if isinstance(max_functions, bool):
        raise _IdaFailure(f"Invalid max_functions {max_functions!r}.", "IDA_ERROR")
    limit_n = int(max_functions)
    if marker_claimed:
        marker = os.path.join(dest, ".streaming")
    else:
        marker, claim_token = _ida_claim_export_marker(dest)
    try:
        _ida_preserve_unowned_readme(dest)
        _ida_invalidate_export_bundle(dest)
        py_exe = os.environ.get("GHYDRA_IDA_PYTHON", "").strip() or sys.executable
        try:
            proc = _ida_run_idalib_subprocess(
                [
                    py_exe, "-c", _CORE_IDALIB_EXPORT_SCRIPT,
                    target, dest, json.dumps(wanted), str(limit_n),
                    "1" if include_disasm else "0", claim_token,
                ],
                dest,
                marker,
                claim_token,
                timeout=600,
            )
        except subprocess.TimeoutExpired as exc:
            raise _IdaFailure("Offline idalib export timed out.", "IDA_TIMEOUT") from exc
        except OSError as exc:
            raise _IdaFailure(
                f"Failed to launch idalib Python interpreter {py_exe!r}: {exc}",
                "IDA_MISSING" if isinstance(exc, FileNotFoundError) else "IDA_ERROR",
            ) from exc
        if proc.returncode != 0:
            stderr = (proc.stderr or "").strip()
            if "MISSING_IDAPRO" in stderr or proc.returncode == 12:
                raise _IdaFailure(
                    "idalib ('idapro' Python package) is not installed; set GHYDRA_IDA_PYTHON or use backend='mcp'.",
                    "IDA_MISSING",
                )
            if "lock" in stderr.lower():
                raise _IdaFailure(f"IDB appears locked by another IDA instance: {stderr}", "IDA_IDB_LOCKED")
            raise _IdaFailure(f"idalib export failed (exit {proc.returncode}): {stderr or proc.stdout}", "IDA_ERROR")
        records = _ida_index_records(dest)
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
            and _ida_is_contained_export_file(dest, r.get("file_asm"))
            for r in records
        )
        actual_c = bool(records) and all(
            bool(r.get("file_c"))
            and not bool(r.get("c_truncated"))
            and _ida_is_contained_export_file(dest, r.get("file_c"))
            for r in records
        )
        md5 = ""
        image_base = None
        total_functions = None
        complete = (not wanted) and (limit_n < 0 or len(records) < limit_n)
        meta_file = os.path.join(dest, ".idalib_meta.json")
        try:
            if os.path.isfile(meta_file):
                with open(meta_file, "r", encoding="utf-8") as mf:
                    meta_extra = json.load(mf)
                if isinstance(meta_extra, dict):
                    md5 = _core_ida_is_valid_md5(meta_extra.get("md5"))
                    raw_base = meta_extra.get("image_base")
                    if raw_base not in (None, ""):
                        image_base = str(raw_base).strip()
                    if meta_extra.get("total_functions") is not None:
                        total_functions = int(meta_extra["total_functions"])
                    if "complete" in meta_extra:
                        complete = bool(meta_extra["complete"])
                os.remove(meta_file)
        except (OSError, ValueError):
            pass
        md5_file = os.path.join(dest, ".idalib_md5")
        try:
            if os.path.isfile(md5_file):
                if not md5:
                    with open(md5_file, "r", encoding="utf-8") as mf:
                        md5 = _core_ida_is_valid_md5(mf.read())
                os.remove(md5_file)
        except OSError:
            pass
        readme_text = _core_ida_render_export_readme(target, md5, "idalib", records, failed)
        _ida_atomic_write_text(dest, "README.md", readme_text)
        meta_doc = {
            "binary": os.path.abspath(str(target)),
            "md5": md5,
            "idb_path": idb_identity,
            "image_base": image_base,
            "backend": "idalib",
            "created": time.time(),
            "failed": failed,
            "filtered": bool(wanted),
            "max_functions": limit_n,
            "total_functions": total_functions,
            "complete": complete,
            "c_complete": actual_c,
            "include_disasm": actual_disasm,
        }
        try:
            meta_doc["mtime"] = os.path.getmtime(meta_doc["binary"])
            meta_doc["size"] = os.path.getsize(meta_doc["binary"])
        except OSError:
            pass
        _ida_atomic_write_text(dest, ".ghydra.json", json.dumps(meta_doc, indent=2))
        try:
            os.unlink(os.path.join(dest, ".ghydra_attempt"))
        except OSError:
            pass
        return len(records), failed
    except BaseException:
        _ida_invalidate_export_bundle(dest, attempt_files=_ida_read_attempt_manifest(dest))
        raise
    finally:
        if not marker_claimed:
            _ida_release_export_marker(marker, claim_token)


@mcp.tool()
@text_output
def ida_export_start(functions: str | None = None, max_functions: int = 500,
                     include_disasm: bool = True, force: bool = False,
                     backend: str = "mcp", idb_path: str = "",
                     ida_port: int | None = None, ida_url: str = "",
                     job_id: str | None = None) -> dict:
    """Export an IDA database to a persistent directory bundle in background.

    Supports both an active ``ida-pro-mcp`` server (``backend="mcp"``) and direct
    offline ``idapro`` analysis (``backend="idalib"`` with ``idb_path``). Writes
    ``index.jsonl``, per-function ``.c`` and ``.asm`` files, ``README.md``, and
    ``.ghydra.json`` under ``~/.ghydra/ida/<digest>/`` for ``ida://export/...``.

    Args:
        functions: Optional comma-separated function names/addresses to export
        max_functions: Maximum functions to export (default: 500)
        include_disasm: Also export per-function disassembly (default: True)
        force: Re-export even if a matching cached export exists (default: False)
        backend: Export backend: 'mcp' (default) or 'idalib' (offline idapro)
        idb_path: Binary or .i64/.idb path (required when backend='idalib')
        ida_port: Optional explicit ida-pro-mcp port
        ida_url: Optional explicit ida-pro-mcp /mcp URL
        job_id: Optional job identifier

    Returns:
        dict: Export job status, digest, directory, and reuse flag
    """
    try:
        mode = str(backend or "mcp").strip().lower()
        if mode not in ("mcp", "idalib"):
            return _ida_error(f"Unsupported backend {backend!r}; expected 'mcp' or 'idalib'.", code="IDA_ERROR")
        if isinstance(max_functions, bool):
            return _ida_error(f"Invalid max_functions {max_functions!r}; expected positive integer.", code="IDA_ERROR")
        try:
            max_fn_int = int(max_functions)
        except (TypeError, ValueError) as exc:
            return _ida_error(f"Invalid max_functions {max_functions!r}: {exc}", code="IDA_ERROR")
        if max_fn_int <= 0:
            return _ida_error(f"Invalid max_functions {max_fn_int}; expected > 0.", code="IDA_ERROR")
        wanted = [p.strip() for p in str(functions or "").split(",") if p.strip()]
        settings = _ida_settings()
        if not settings["enabled"]:
            return _ida_error(
                'IDA integration is disabled. Set GHYDRA_IDA=1 or {"ida": {"enabled": true}} in ~/.ghydra/config.json.',
                code="IDA_DISABLED",
            )

        if mode == "idalib":
            raw_target = str(idb_path or "").strip()
            if not raw_target:
                return _ida_error("Target binary or IDB path (idb_path) is required for idalib export.", code="IDA_NOT_FOUND")
            target = os.path.abspath(os.path.expanduser(raw_target))
            if not os.path.isfile(target):
                return _ida_error(f"Target binary or IDB file does not exist for idalib: {idb_path!r}.", code="IDA_NOT_FOUND")
            source_binary = target
            md5 = ""
            idb_identity = target
            image_base = None
            digest = _ida_export_digest(source_binary, idb_path=idb_identity)
            dest = os.path.join(_ida_export_root(), digest)
            runner = lambda tok: _ida_run_idalib_export(
                target, dest, wanted, max_fn_int, include_disasm,
                marker_claimed=True, claim_token=tok, idb_identity=idb_identity,
            )
        else:
            endpoint, settings = _ida_select_endpoint(ida_port, ida_url)
            health = _ida_call_tool(
                endpoint, "server_health", {},
                allow_remote=settings["allow_remote"], allow_unsafe=settings["allow_unsafe"],
            ).get("data") or {}
            meta = _ida_read_metadata(endpoint)
            source_binary = str(
                meta.get("path")
                or (health.get("input_path") if isinstance(health, dict) else "")
                or (health.get("idb_path") if isinstance(health, dict) else "")
                or "ida"
            )
            md5 = _core_ida_is_valid_md5(meta.get("md5"))
            idb_identity = str(
                (health.get("idb_path") if isinstance(health, dict) else "")
                or meta.get("idb_path")
                or meta.get("path")
                or source_binary
                or ""
            )
            image_base = meta.get("base")
            if image_base in (None, "") and isinstance(health, dict):
                image_base = health.get("imagebase")
            digest = _ida_export_digest(source_binary, md5=md5, idb_path=idb_identity, image_base=image_base)
            dest = os.path.join(_ida_export_root(), digest)
            runner = lambda _tok: _ida_run_mcp_export(
                endpoint, settings, dest, source_binary, md5,
                wanted, max_fn_int, include_disasm, marker_claimed=True,
                idb_identity=idb_identity, image_base=image_base,
            )

        _ida_guard_unowned_export_dir(dest, force=force)
        norm_dest = os.path.normcase(os.path.abspath(dest))
        identifier = job_id or f"ida-{uuid.uuid4().hex[:8]}"
        with _IDA_JOBS_LOCK:
            prior = _IDA_JOBS.get(identifier)
            if prior is not None and prior.get("status") == "running":
                return _ida_error(
                    f"IDA export job {identifier!r} is already running.",
                    code="IDA_BUSY",
                )
            for existing_job in _IDA_JOBS.values():
                if (
                    os.path.normcase(os.path.abspath(str(existing_job.get("dir") or ""))) == norm_dest
                    and existing_job.get("status") == "running"
                ):
                    return _ida_error(
                        f"An IDA export is already running for this binary (job {existing_job.get('id')}).",
                        code="IDA_BUSY",
                    )

            state = None if force else _ida_export_state(dest)
            provenance_ok = bool(state and _ida_export_matches(state, source_binary, md5=md5))
            session_ok = bool(
                state
                and _core_ida_export_session_matches(
                    state, idb_path=idb_identity, image_base=image_base
                )
            )
            covers = bool(
                provenance_ok
                and session_ok
                and _core_ida_export_covers(
                    state,
                    wanted,
                    max_functions=max_fn_int,
                    include_disasm=include_disasm,
                )
            )
            if covers and state:
                job = {
                    "id": identifier, "digest": digest, "dir": dest, "binary": source_binary,
                    "status": "done", "reused": True, "functions": state["functions"],
                    "failed": state["failed"], "started_at": time.time(), "finished_at": time.time(),
                }
                _IDA_JOBS[identifier] = job
                return {"success": True, "result": dict(job)}

        marker, claim_token = _ida_claim_export_marker(dest, identifier)
        with _IDA_JOBS_LOCK:
            prior = _IDA_JOBS.get(identifier)
            if prior is not None and prior.get("status") == "running":
                _ida_release_export_marker(marker, claim_token)
                return _ida_error(
                    f"IDA export job {identifier!r} is already running.",
                    code="IDA_BUSY",
                )
            for existing_job in _IDA_JOBS.values():
                if (
                    os.path.normcase(os.path.abspath(str(existing_job.get("dir") or ""))) == norm_dest
                    and existing_job.get("status") == "running"
                ):
                    _ida_release_export_marker(marker, claim_token)
                    return _ida_error(
                        f"An IDA export is already running for this binary (job {existing_job.get('id')}).",
                        code="IDA_BUSY",
                    )
            job = {
                "id": identifier, "digest": digest, "dir": dest, "binary": source_binary,
                "status": "running", "reused": False, "functions": 0, "failed": 0,
                "started_at": time.time(), "finished_at": None, "error": None,
            }
            _IDA_JOBS[identifier] = job
            initial_job = dict(job)

        def _worker():
            try:
                count, failed = runner(claim_token)
                _ida_release_export_marker(marker, claim_token)
                with _IDA_JOBS_LOCK:
                    job["status"] = "done"
                    job["functions"] = count
                    job["failed"] = failed
                    job["finished_at"] = time.time()
            except Exception as exc:  # noqa: BLE001
                _ida_release_export_marker(marker, claim_token)
                with _IDA_JOBS_LOCK:
                    job["status"] = "failed"
                    job["error"] = str(exc)
                    job["finished_at"] = time.time()
            finally:
                _ida_release_export_marker(marker, claim_token)

        try:
            threading.Thread(target=_worker, daemon=True).start()
        except Exception as exc:
            _ida_release_export_marker(marker, claim_token)
            with _IDA_JOBS_LOCK:
                job["status"] = "failed"
                job["error"] = str(exc)
                job["finished_at"] = time.time()
            return _ida_error(f"Failed to start IDA export worker thread: {exc}", code="IDA_ERROR")
        return {"success": True, "result": initial_job}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def ida_export_status(job_id: str | None = None) -> dict:
    """Check IDA export jobs or cached exports on disk.

    Args:
        job_id: Specific background job ID from ida_export_start (optional)

    Returns:
        dict: Job status record or list of all jobs and cached disk exports
    """
    with _IDA_JOBS_LOCK:
        if job_id:
            job = _IDA_JOBS.get(job_id)
            if job is None:
                return _ida_error(f"Unknown IDA export job {job_id!r}.", code="IDA_NOT_FOUND")
            return {"success": True, "result": dict(job)}
        jobs = [dict(j) for j in _IDA_JOBS.values()]
    return {"success": True, "result": {"jobs": jobs, "exports": _ida_list_exports()}}


@mcp.tool()
@text_output
def ida_export_read(directory_or_digest: str, function: str | None = None,
                    artifact: str = "c", max_bytes: int = 40000) -> dict:
    """Read an artifact (C pseudocode, ASM, index, or README) from an IDA export.

    Args:
        directory_or_digest: 12-hex export digest or directory path
        function: Function name or address (required for 'c' or 'asm')
        artifact: Artifact kind ('c', 'asm', 'index', or 'readme')
        max_bytes: Maximum bytes to return (default: 40000)

    Returns:
        dict: Artifact content, function metadata, and truncation status
    """
    art = str(artifact or "c").strip().lower()
    if art not in ("c", "asm", "index", "readme"):
        return _ida_error(f"Unsupported artifact {artifact!r}; expected c, asm, index, or readme.", code="IDA_ERROR")
    limit = max(1, int(max_bytes or 40000))
    try:
        directory = _ida_export_dir_for(directory_or_digest)
        records = _ida_index_records(directory)
        if art == "index":
            kept = []
            used = 2
            idx_trunc = False
            for rec in records:
                chunk_len = len(json.dumps(rec)) + (2 if kept else 0)
                if kept and used + chunk_len > limit:
                    idx_trunc = True
                    break
                kept.append(rec)
                used += chunk_len
            res_idx = {"digest": os.path.basename(directory), "artifact": "index", "total": len(records), "records": kept}
            if idx_trunc:
                res_idx["truncated"] = True
            return {"success": True, "result": res_idx}
        if art == "readme":
            if not (os.path.isfile(os.path.join(directory, ".ghydra.json")) or os.path.isfile(os.path.join(directory, "index.jsonl"))):
                return _ida_error(f"{directory} is not a valid IDA export directory.", code="IDA_NOT_FOUND")
            text, truncated = _ida_safe_export_read(directory, "README.md", limit)
            return {"success": True, "result": {"digest": os.path.basename(directory), "artifact": "readme", "truncated": truncated, "text": text}}
        wanted = str(function or "").strip()
        if not wanted:
            return _ida_error(f"Function is required for artifact {art!r}.", code="IDA_NOT_FOUND")
        match, ambiguous = _core_ida_resolve_export_record(records, wanted)
        if ambiguous:
            candidates = ", ".join(f"{r.get('name')} ({r.get('addr')})" for r in ambiguous[:5])
            return _ida_error(
                f"Function {wanted!r} is ambiguous in IDA export (matches: {candidates}); specify exact name or address.",
                code="IDA_ERROR",
            )
        if match is None:
            return _ida_error(f"Function {wanted!r} not found in IDA export.", code="IDA_NOT_FOUND")
        filename = match.get("file_c" if art == "c" else "file_asm")
        if not filename:
            return _ida_error(f"Artifact {art!r} missing for {wanted!r}.", code="IDA_NOT_FOUND")
        text, byte_truncated = _ida_safe_export_read(directory, str(filename), limit)
        source_truncated = bool(match.get("asm_truncated")) if art == "asm" else bool(match.get("c_truncated"))
        if source_truncated:
            banner = "[export truncated: partial disassembly]" if art == "asm" else "[export truncated: partial decompilation]"
            if banner not in text:
                text = f"{text.rstrip()}\n\n{banner}\n" if text.strip() else f"{banner}\n"
        res_doc = {
            "digest": os.path.basename(directory), "artifact": art,
            "function": match.get("name"), "addr": match.get("addr"),
            "truncated": bool(byte_truncated or source_truncated), "text": text,
        }
        if source_truncated:
            res_doc["asm_truncated" if art == "asm" else "c_truncated"] = True
        return {"success": True, "result": res_doc}
    except _IdaFailure as exc:
        return _ida_error(str(exc), code=exc.code)


@mcp.resource("ida://exports", name="ida-exports", mime_type="application/json")
def ida_exports_resource() -> str:
    """List every cached IDA Pro export under ~/.ghydra/ida/ as JSON."""
    exports = _ida_list_exports()
    return json.dumps({"count": len(exports), "exports": exports}, indent=2)


@mcp.resource("ida://export/{digest}/index.jsonl", name="ida-export-index",
              mime_type="application/x-ndjson")
def ida_export_index_resource(digest: str) -> str:
    """Read ``index.jsonl`` for one IDA export digest."""
    if not _IDA_DIGEST_RE.match(digest or ""):
        raise ValueError(f"Invalid IDA export digest {digest!r}")
    try:
        text, _ = _ida_safe_export_read(_ida_export_dir_for(digest), "index.jsonl", 0)
        return text
    except _IdaFailure as exc:
        raise ValueError(str(exc)) from None


@mcp.resource("ida://export/{digest}/README.md", name="ida-export-readme",
              mime_type="text/markdown")
def ida_export_readme_resource(digest: str) -> str:
    """Read ``README.md`` for one IDA export digest."""
    if not _IDA_DIGEST_RE.match(digest or ""):
        raise ValueError(f"Invalid IDA export digest {digest!r}")
    try:
        text, _ = _ida_safe_export_read(_ida_export_dir_for(digest), "README.md", 0)
        return text
    except _IdaFailure as exc:
        raise ValueError(str(exc)) from None


def _ida_resource_function(digest: str, function: str, artifact: str) -> str:
    if not _IDA_DIGEST_RE.match(digest or ""):
        raise ValueError(f"Invalid IDA export digest {digest!r}")
    try:
        directory = _ida_export_dir_for(digest)
        name = unquote(function)
        records = _ida_index_records(directory)
        match, ambiguous = _core_ida_resolve_export_record(records, name)
        if ambiguous:
            candidates = ", ".join(f"{r.get('name')} ({r.get('addr')})" for r in ambiguous[:5])
            raise ValueError(
                f"Function {name!r} is ambiguous in IDA export {digest} (matches: {candidates}); "
                "specify exact name or address"
            )
        if match is None:
            raise ValueError(f"Function {name!r} not in IDA export {digest}")
        rel = match.get("file_c" if artifact == "c" else "file_asm")
        if not rel:
            raise ValueError(f"No {artifact} file for {name!r}")
        text, _ = _ida_safe_export_read(directory, str(rel), 0)
        if artifact == "asm" and match.get("asm_truncated"):
            text = "; WARNING: disassembly truncated at export pagination limit (partial function)\n" + text
        elif artifact == "c" and match.get("c_truncated"):
            text = "/* WARNING: decompilation truncated at export line limit (partial function) */\n" + text
        return text
    except _IdaFailure as exc:
        raise ValueError(str(exc)) from None


@mcp.resource("ida://export/{digest}/{function}.c", name="ida-export-c",
              mime_type="text/x-c")
def ida_export_c_resource(digest: str, function: str) -> str:
    """Read Hex-Rays recovered C for one exported IDA function."""
    return _ida_resource_function(digest, function, "c")


@mcp.resource("ida://export/{digest}/{function}.asm", name="ida-export-asm",
              mime_type="text/plain")
def ida_export_asm_resource(digest: str, function: str) -> str:
    """Read disassembly for one exported IDA function."""
    return _ida_resource_function(digest, function, "asm")


# ================= Frida Dynamic Instrumentation =================

FridaHooksArg = Annotated[str, BeforeValidator(_x64dbg_arguments_text)]
_FRIDA_DEFAULT_DEVICE = "local"


class _FridaFailure(Exception):
    """Typed failure inside the standalone bridge Frida driver."""

    def __init__(self, message: str, code: str = "FRIDA_ERROR") -> None:
        super().__init__(message)
        self.code = code


def _frida_error(message: str, code: str = "FRIDA_ERROR") -> dict:
    return {"success": False, "error": {"code": code, "message": message}}


def _frida_config_section() -> dict:
    try:
        with open(KUNA_CONFIG_FILE, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, ValueError):
        raw = {}
    return raw.get("frida") if isinstance(raw, dict) and isinstance(raw.get("frida"), dict) else {}


def _frida_settings() -> dict:
    cfg = _frida_config_section()
    if "enabled" in cfg and cfg["enabled"] is not None:
        enabled = _kuna_truthy(cfg["enabled"])
    elif os.environ.get("GHYDRA_FRIDA") is not None:
        enabled = _kuna_truthy(os.environ.get("GHYDRA_FRIDA"))
    else:
        enabled = False

    device = str(cfg.get("device") or os.environ.get("GHYDRA_FRIDA_DEVICE") or _FRIDA_DEFAULT_DEVICE).strip() or _FRIDA_DEFAULT_DEVICE
    allow_remote = (
        _kuna_truthy(cfg["allow_remote"])
        if cfg.get("allow_remote") is not None
        else _kuna_truthy(os.environ.get("GHYDRA_FRIDA_ALLOW_REMOTE", ""))
    )
    allow_usb = (
        _kuna_truthy(cfg["allow_usb"])
        if cfg.get("allow_usb") is not None
        else _kuna_truthy(os.environ.get("GHYDRA_FRIDA_ALLOW_USB", ""))
    )
    allow_custom_script = (
        _kuna_truthy(cfg["allow_custom_script"])
        if cfg.get("allow_custom_script") is not None
        else _kuna_truthy(os.environ.get("GHYDRA_FRIDA_ALLOW_CUSTOM_SCRIPT", ""))
    )
    return {
        "enabled": enabled,
        "device": device,
        "allow_remote": allow_remote,
        "allow_usb": allow_usb,
        "allow_custom_script": allow_custom_script,
    }


def _frida_check_available() -> dict:
    import importlib
    try:
        mod = importlib.import_module("frida")
        ver = str(getattr(mod, "__version__", "unknown"))
        return {"available": True, "version": ver, "detail": f"frida {ver}"}
    except Exception as exc:  # noqa: BLE001
        return {
            "available": False,
            "version": None,
            "detail": f"frida Python package unavailable ({exc}); install with `pip install frida`",
        }


def _frida_import():
    import importlib
    try:
        return importlib.import_module("frida")
    except Exception as exc:  # noqa: BLE001
        raise _FridaFailure(
            f"Frida Python bindings are not installed ({exc}); install with `pip install frida`.",
            "FRIDA_MISSING",
        ) from exc


def _frida_state_root() -> str:
    override = os.environ.get("GHYDRA_STATE_DIR", "").strip()
    return os.path.abspath(os.path.expanduser(override)) if override else os.path.join(os.path.expanduser("~"), ".ghydra")


def _frida_captures_dir() -> str:
    return os.path.join(_frida_state_root(), "frida", "captures")


def _frida_dumps_dir() -> str:
    return os.path.join(_frida_state_root(), "frida", "dumps")


def _frida_safe_capture_path(capture_id: str) -> str:
    try:
        clean_id = _core_frida_validate_capture_id(capture_id)
    except ValueError as exc:
        raise _FridaFailure(str(exc), "FRIDA_ERROR") from exc
    root = _frida_captures_dir()
    os.makedirs(root, exist_ok=True)
    cand = os.path.join(root, f"{clean_id}.json")
    if os.path.islink(cand):
        raise _FridaFailure(f"Refusing symlink capture path {cand}.", "FRIDA_ERROR")
    root_real = os.path.realpath(root)
    cand_real = os.path.realpath(cand)
    if not cand_real.startswith(root_real + os.sep):
        raise _FridaFailure(f"Capture path {cand} escapes capture root.", "FRIDA_ERROR")
    return cand


def _frida_atomic_write_bytes(path: str, data: bytes) -> None:
    import tempfile
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", dir=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _frida_get_device(settings: dict, device_override: str = "") -> tuple[Any, str]:
    if not settings.get("enabled"):
        raise _FridaFailure(
            'Frida integration is disabled. Set GHYDRA_FRIDA=1 or {"frida": {"enabled": true}} in ~/.ghydra/config.json.',
            "FRIDA_DISABLED",
        )
    spec = str(device_override or settings.get("device") or _FRIDA_DEFAULT_DEVICE).strip() or _FRIDA_DEFAULT_DEVICE
    lowered = spec.lower()
    if lowered == "usb" and not settings.get("allow_usb"):
        raise _FridaFailure(
            "Refusing USB Frida device without allow_usb=True (GHYDRA_FRIDA_ALLOW_USB=1).",
            "FRIDA_REMOTE_REFUSED",
        )
    if ":" in spec and lowered not in ("local", "usb"):
        host_part = spec.rsplit(":", 1)[0].strip()
        if not _ida_is_loopback(host_part) and not settings.get("allow_remote"):
            raise _FridaFailure(
                f"Refusing remote Frida device {spec!r} without allow_remote=True (GHYDRA_FRIDA_ALLOW_REMOTE=1).",
                "FRIDA_REMOTE_REFUSED",
            )
    elif lowered not in ("local", "usb") and not lowered.startswith("socket:"):
        if not settings.get("allow_remote"):
            raise _FridaFailure(
                f"Refusing non-local Frida device {spec!r} without allow_remote=True.",
                "FRIDA_REMOTE_REFUSED",
            )
    frida_mod = _frida_import()
    try:
        if lowered == "local":
            return frida_mod.get_local_device(), spec
        if lowered == "usb":
            return frida_mod.get_usb_device(timeout=5), spec
        if ":" in spec:
            return frida_mod.get_device_manager().add_remote_device(spec), spec
        return frida_mod.get_device(spec, timeout=5), spec
    except _FridaFailure:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _FridaFailure(f"Failed to acquire Frida device {spec!r}: {exc}", "FRIDA_MISSING") from exc


def _frida_target_arg(target: str) -> Any:
    text = str(target or "").strip()
    if not text:
        raise _FridaFailure("Process target (name, executable path, or PID) is required.", "FRIDA_ERROR")
    return int(text) if text.isdigit() else text


def _frida_load_capture(capture_id: str) -> dict:
    path = _frida_safe_capture_path(capture_id)
    if not os.path.isfile(path):
        raise _FridaFailure(f"Frida capture {capture_id!r} not found.", "FRIDA_NOT_FOUND")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise _FridaFailure(f"Failed to read Frida capture {capture_id!r}: {exc}", "FRIDA_ERROR") from exc
    if not isinstance(data, dict):
        raise _FridaFailure(f"Malformed Frida capture {capture_id!r}.", "FRIDA_ERROR")
    data.setdefault("id", capture_id)
    return data


@mcp.tool()
@text_output
def frida_status() -> dict:
    """Check Frida configuration and optional ``frida`` Python binding availability.

    Returns:
        dict: Resolved Frida settings and backend readiness details
    """
    return {"success": True, "result": {"config": _frida_settings(), "backend": _frida_check_available()}}


@mcp.tool()
@text_output
def frida_processes(filter_pattern: str = "", device: str = "") -> dict:
    """Enumerate running processes on a Frida device (opt-in required).

    Args:
        filter_pattern: Optional substring or PID filter
        device: Frida device spec ('local', 'usb', or 'host:port')

    Returns:
        dict: Process list (pid, name) visible to Frida
    """
    try:
        dev, dev_name = _frida_get_device(_frida_settings(), device)
        raw_procs = dev.enumerate_processes()
        filt = str(filter_pattern or "").strip().lower()
        items = []
        for p in raw_procs:
            pid = p.get("pid") if isinstance(p, dict) else getattr(p, "pid", None)
            name = str(p.get("name", "") if isinstance(p, dict) else getattr(p, "name", ""))
            if filt and filt not in name.lower() and filt != str(pid):
                continue
            items.append({"pid": pid, "name": name})
        return {"success": True, "result": {"device": dev_name, "count": len(items), "processes": items[:500], "truncated": len(items) > 500}}
    except _FridaFailure as exc:
        return _frida_error(str(exc), code=exc.code)
    except Exception as exc:  # noqa: BLE001
        return _frida_error(f"Failed to enumerate Frida processes: {exc}", code="FRIDA_ERROR")


@mcp.tool()
@text_output
def frida_modules(target: str, filter_pattern: str = "", device: str = "") -> dict:
    """List loaded modules and ASLR runtime base addresses for a target process.

    Args:
        target: Running process PID or process name
        filter_pattern: Optional substring filter on module name or path
        device: Frida device spec (default: configured device or 'local')

    Returns:
        dict: Loaded module list with runtime base addresses, sizes, and paths
    """
    session = None
    script = None
    try:
        dev, dev_name = _frida_get_device(_frida_settings(), device)
        session = dev.attach(_frida_target_arg(target))
        script = session.create_script(
            "'use strict'; rpc.exports = { mods: function () { return Process.enumerateModules().map(function (m) { return {name: m.name, base: m.base.toString(), size: m.size, path: m.path}; }); } };"
        )
        script.load()
        raw_mods = script.exports_sync.mods()
        filt = str(filter_pattern or "").strip().lower()
        mods = [
            m for m in (raw_mods or [])
            if isinstance(m, dict) and (not filt or filt in str(m.get("name") or "").lower() or filt in str(m.get("path") or "").lower())
        ]
        return {"success": True, "result": {"device": dev_name, "target": str(target), "count": len(mods), "modules": mods[:500], "truncated": len(mods) > 500}}
    except _FridaFailure as exc:
        return _frida_error(str(exc), code=exc.code)
    except Exception as exc:  # noqa: BLE001
        msg = str(exc)
        code = "FRIDA_NOT_FOUND" if "unable to find" in msg.lower() or "not found" in msg.lower() else "FRIDA_ERROR"
        return _frida_error(f"Failed to list Frida modules for {target!r}: {msg}", code=code)
    finally:
        for obj, meth in ((script, "unload"), (session, "detach")):
            if obj is not None:
                try:
                    getattr(obj, meth)()
                except Exception:  # noqa: BLE001
                    pass


@mcp.tool()
@text_output
def frida_capture(
    target: str,
    hooks_json: FridaHooksArg,
    duration_sec: float = 3.0,
    spawn: bool = False,
    scenario: str = "",
    stalker_module: str = "",
    max_events: int = 2000,
    capture_id: str = "",
    module_name: str = "",
    static_image_base: str = "",
    runtime_module_base: str = "",
    device: str = "",
) -> dict:
    """Capture dynamic function calls and optional Stalker coverage into a scenario ledger.

    Args:
        target: Running PID/process name, or executable path when spawn=True
        hooks_json: JSON hook list or comma-separated targets (e.g. 'export:strcmp,rva:0x1000')
        duration_sec: Capture duration window in seconds (default: 3.0, max: 120.0)
        spawn: Spawn and resume target executable instead of attaching (default: False)
        scenario: Optional human label for the scenario
        stalker_module: Optional module name for Stalker basic-block coverage collection
        max_events: Maximum events to retain before truncating (default: 2000)
        capture_id: Optional explicit capture ID (default: generated)
        module_name: Default module name for relative/export hooks
        static_image_base: Optional static image base (e.g. '0x140000000') for RVA mapping
        runtime_module_base: Optional runtime ASLR base for RVA mapping
        device: Frida device spec

    Returns:
        dict: Persisted capture metadata, summary counts, events, and coverage RVAs
    """
    session = None
    script = None
    spawned_pid = None
    try:
        settings = _frida_settings()
        dev, dev_name = _frida_get_device(settings, device)
        if isinstance(duration_sec, bool) or not math.isfinite(float(duration_sec)) or float(duration_sec) <= 0:
            raise _FridaFailure(f"Invalid duration_sec {duration_sec!r}; expected finite > 0.", "FRIDA_ERROR")
        dur = min(float(duration_sec), _CORE_FRIDA_MAX_DURATION_SEC)
        if isinstance(max_events, bool) or int(max_events) <= 0:
            raise _FridaFailure(f"Invalid max_events {max_events!r}; expected > 0.", "FRIDA_ERROR")
        cap_events = min(int(max_events), _CORE_FRIDA_MAX_CAPTURE_EVENTS)

        try:
            norm_hooks = _core_frida_normalize_hook_specs(
                hooks_json,
                static_image_base=static_image_base or None,
                runtime_module_base=runtime_module_base or None,
                module_name=module_name,
            )
            cid = _core_frida_validate_capture_id(capture_id) if capture_id else f"cap-{_core_frida_capture_digest(str(target), scenario)}-{uuid.uuid4().hex[:6]}"
        except ValueError as exc:
            raise _FridaFailure(str(exc), "FRIDA_ERROR") from exc

        agent_js = _core_frida_build_capture_agent_js(norm_hooks, stalker_module=stalker_module, max_events=cap_events)
        events = []
        hook_errors = []
        ready_hooks = []
        coverage_rvas = []
        truncated = False
        ev_lock = Lock()
        done_ev = threading.Event()

        def _on_message(msg: dict, _data: Any) -> None:
            nonlocal truncated
            if not isinstance(msg, dict):
                return
            if msg.get("type") == "error":
                with ev_lock:
                    hook_errors.append({"error": str(msg.get("description") or msg)})
                return
            if msg.get("type") != "send":
                return
            payload = msg.get("payload")
            if not isinstance(payload, dict):
                return
            kind = payload.get("type")
            with ev_lock:
                if kind == "event" and isinstance(payload.get("event"), dict):
                    if len(events) < cap_events:
                        events.append(payload["event"])
                    if len(events) >= cap_events:
                        truncated = True
                        done_ev.set()
                elif kind == "truncated":
                    truncated = True
                    done_ev.set()
                elif kind == "hook_ready":
                    ready_hooks.append(payload)
                elif kind == "hook_error":
                    hook_errors.append(payload)

        if spawn:
            tgt_text = str(target or "").strip()
            if not tgt_text:
                raise _FridaFailure("Executable path/identifier is required with spawn=True.", "FRIDA_ERROR")
            spawned_pid = dev.spawn([tgt_text])
            session = dev.attach(spawned_pid)
        else:
            session = dev.attach(_frida_target_arg(target))
        script = session.create_script(agent_js)
        script.on("message", _on_message)
        script.load()
        if spawned_pid is not None:
            dev.resume(spawned_pid)
        done_ev.wait(timeout=dur)
        if stalker_module and script is not None:
            try:
                exports = getattr(script, "exports_sync", None)
                if exports is not None and hasattr(exports, "get_coverage"):
                    coverage_rvas = list(exports.get_coverage() or [])
                elif exports is not None and hasattr(exports, "getCoverage"):
                    coverage_rvas = list(exports.getCoverage() or [])
            except Exception:  # noqa: BLE001
                coverage_rvas = []

        rt_ea = _core_frida_parse_ea(runtime_module_base)
        st_ea = _core_frida_parse_ea(static_image_base)
        doc = {
            "id": cid,
            "target": str(target),
            "scenario": str(scenario or ""),
            "device": dev_name,
            "spawn": bool(spawn),
            "runtime_module_base": hex(rt_ea) if rt_ea is not None else None,
            "static_image_base": hex(st_ea) if st_ea is not None else None,
            "hooks": norm_hooks,
            "ready_hooks": ready_hooks,
            "hook_errors": hook_errors,
            "events": events,
            "coverage_rvas": coverage_rvas,
            "truncated": truncated,
            "created_at": time.time(),
        }
        doc["summary"] = _core_frida_summarize_capture(doc)
        out_path = _frida_safe_capture_path(cid)
        _frida_atomic_write_bytes(out_path, json.dumps(doc, indent=2, default=str).encode("utf-8"))
        doc["path"] = out_path
        return {"success": True, "result": doc}
    except _FridaFailure as exc:
        return _frida_error(str(exc), code=exc.code)
    except Exception as exc:  # noqa: BLE001
        return _frida_error(f"Frida capture failed for {target!r}: {exc}", code="FRIDA_ERROR")
    finally:
        for obj, meth in ((script, "unload"), (session, "detach")):
            if obj is not None:
                try:
                    getattr(obj, meth)()
                except Exception:  # noqa: BLE001
                    pass
        if spawned_pid is not None:
            try:
                dev.kill(spawned_pid)
            except Exception:  # noqa: BLE001
                pass


@mcp.tool()
@text_output
def frida_captures() -> dict:
    """List saved Frida scenario captures under ~/.ghydra/frida/captures/.

    Returns:
        dict: Saved capture summaries and count
    """
    try:
        root = _frida_captures_dir()
        items = []
        if os.path.isdir(root):
            root_real = os.path.realpath(root)
            for name in sorted(os.listdir(root)):
                if not name.lower().endswith(".json"):
                    continue
                cand = os.path.join(root, name)
                if os.path.islink(cand) or not os.path.isfile(cand):
                    continue
                if not os.path.realpath(cand).startswith(root_real + os.sep):
                    continue
                try:
                    with open(cand, "r", encoding="utf-8") as handle:
                        doc = json.load(handle)
                except (OSError, ValueError):
                    continue
                if not isinstance(doc, dict):
                    continue
                sm = doc.get("summary") if isinstance(doc.get("summary"), dict) else _core_frida_summarize_capture(doc)
                items.append({
                    "id": doc.get("id") or os.path.splitext(name)[0],
                    "target": doc.get("target") or "",
                    "scenario": doc.get("scenario") or "",
                    "event_count": sm.get("event_count", 0),
                    "unique_hooks": sm.get("unique_hooks", 0),
                    "coverage_block_count": sm.get("coverage_block_count", 0),
                    "truncated": bool(doc.get("truncated")),
                    "created_at": doc.get("created_at"),
                    "path": cand,
                })
        return {"success": True, "result": {"captures": items, "count": len(items)}}
    except Exception as exc:  # noqa: BLE001
        return _frida_error(f"Failed to list Frida captures: {exc}", code="FRIDA_ERROR")


@mcp.tool()
@text_output
def frida_compare(capture_a: str, capture_b: str) -> dict:
    """Compare two saved Frida captures (hook coverage, call counts, return values, arguments).

    Args:
        capture_a: Baseline capture ID
        capture_b: Target capture ID to compare against baseline

    Returns:
        dict: Behavioral diff highlighting unique hooks, count deltas, retval/arg diffs, and coverage delta
    """
    try:
        doc_a = _frida_load_capture(capture_a)
        doc_b = _frida_load_capture(capture_b)
        return {"success": True, "result": _core_frida_compare_process_captures(doc_a, doc_b)}
    except _FridaFailure as exc:
        return _frida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def frida_correlate(capture_id: str, apply_comments: bool = False, port: int | None = None) -> dict:
    """Correlate a saved Frida capture with the active Ghidra program and optionally write comments.

    Args:
        capture_id: Saved Frida capture ID
        apply_comments: Write observed runtime call summaries as comments in Ghidra (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Static RVA mappings, matched Ghidra functions, comment annotations, and apply tally
    """
    try:
        cap = _frida_load_capture(capture_id)
        ghidra_port = _get_instance_port(port)
        prog_resp = safe_get(ghidra_port, "program")
        if not isinstance(prog_resp, dict) or prog_resp.get("success") is False or prog_resp.get("error"):
            raise _FridaFailure("Failed to query active Ghidra /program metadata.", "FRIDA_ERROR")
        info = prog_resp.get("result") if isinstance(prog_resp.get("result"), dict) else prog_resp
        g_base = info.get("imageBase") or info.get("image_base")
        if g_base in (None, ""):
            raise _FridaFailure("Active Ghidra program did not report an imageBase.", "FRIDA_ERROR")

        fn_resp = safe_get(ghidra_port, "functions", {"limit": 1000})
        fn_list = fn_resp.get("result") if isinstance(fn_resp, dict) and isinstance(fn_resp.get("result"), list) else []
        try:
            corr = _core_frida_correlate_capture_with_static(cap, g_base, fn_list)
        except ValueError as exc:
            raise _FridaFailure(str(exc), "FRIDA_ERROR") from exc

        applied = 0
        failed = 0
        if apply_comments:
            for ann in corr["annotations"]:
                res = safe_patch(ghidra_port, f"functions/{quote(str(ann['static_addr']), safe='')}", {"comment": ann["comment"]})
                if isinstance(res, dict) and res.get("success", True) is not False and not res.get("error"):
                    applied += 1
                else:
                    failed += 1
        corr["applied_comments"] = applied
        corr["failed_comments"] = failed
        return {"success": True, "result": corr}
    except _FridaFailure as exc:
        return _frida_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def frida_dump_memory(
    target: str,
    address: str,
    size: int,
    output_path: str = "",
    device: str = "",
) -> dict:
    """Dump raw runtime bytes from a live process via Frida into a binary file.

    Args:
        target: Running PID or process name
        address: Runtime hex address to read
        size: Byte count to dump (1..67108864)
        output_path: Optional output path (default: ~/.ghydra/frida/dumps/<file>.bin)
        device: Frida device spec

    Returns:
        dict: Output file path, actual byte count, and SHA-256 digest
    """
    session = None
    script = None
    try:
        dev, dev_name = _frida_get_device(_frida_settings(), device)
        ea = _core_frida_parse_ea(address)
        if ea is None:
            raise _FridaFailure(f"Invalid memory dump address {address!r}.", "FRIDA_ERROR")
        if isinstance(size, bool):
            raise _FridaFailure(f"Invalid memory dump size {size!r}.", "FRIDA_ERROR")
        try:
            nbytes = int(size)
        except (TypeError, ValueError) as exc:
            raise _FridaFailure(f"Invalid memory dump size {size!r}: {exc}", "FRIDA_ERROR") from exc
        if nbytes <= 0 or nbytes > _CORE_FRIDA_MAX_DUMP_BYTES:
            raise _FridaFailure(f"Memory dump size {nbytes} out of range.", "FRIDA_ERROR")

        session = dev.attach(_frida_target_arg(target))
        script = session.create_script(
            "'use strict'; rpc.exports = { dump: function (a, n) { return Memory.readByteArray(ptr(a), n); } };"
        )
        script.load()
        raw_bytes = bytes(script.exports_sync.dump(hex(ea), nbytes) or b"")
        if output_path:
            dest = os.path.abspath(os.path.expanduser(str(output_path)))
            if os.path.islink(dest):
                raise _FridaFailure(f"Refusing symlink dump output path {dest}.", "FRIDA_ERROR")
        else:
            dest = os.path.join(_frida_dumps_dir(), f"dump_{hex(ea)}_{uuid.uuid4().hex[:8]}.bin")
        _frida_atomic_write_bytes(dest, raw_bytes)
        return {
            "success": True,
            "result": {
                "device": dev_name,
                "target": str(target),
                "address": hex(ea),
                "requested_size": nbytes,
                "actual_size": len(raw_bytes),
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                "path": dest,
            },
        }
    except _FridaFailure as exc:
        return _frida_error(str(exc), code=exc.code)
    except Exception as exc:  # noqa: BLE001
        return _frida_error(f"Frida memory dump failed: {exc}", code="FRIDA_ERROR")
    finally:
        for obj, meth in ((script, "unload"), (session, "detach")):
            if obj is not None:
                try:
                    getattr(obj, meth)()
                except Exception:  # noqa: BLE001
                    pass


@mcp.tool()
@text_output
def frida_script(
    target: str,
    script_source: str,
    duration_sec: float = 2.0,
    spawn: bool = False,
    device: str = "",
) -> dict:
    """Execute an analyst-supplied Frida JS script (requires allow_custom_script opt-in).

    Args:
        target: Running PID/process name, or executable path when spawn=True
        script_source: Frida JavaScript source code to evaluate
        duration_sec: Execution window in seconds (default: 2.0)
        spawn: Spawn target executable instead of attaching
        device: Frida device spec

    Returns:
        dict: Captured send() payloads and any script errors
    """
    session = None
    script = None
    spawned_pid = None
    try:
        settings = _frida_settings()
        if not settings.get("enabled"):
            raise _FridaFailure(
                'Frida integration is disabled. Set GHYDRA_FRIDA=1 or {"frida": {"enabled": true}} in ~/.ghydra/config.json.',
                "FRIDA_DISABLED",
            )
        if not settings.get("allow_custom_script"):
            raise _FridaFailure(
                "Refusing arbitrary Frida script without allow_custom_script=True (GHYDRA_FRIDA_ALLOW_CUSTOM_SCRIPT=1).",
                "FRIDA_SCRIPT_REFUSED",
            )
        code_text = str(script_source or "").strip()
        if not code_text:
            raise _FridaFailure("script_source must not be empty.", "FRIDA_ERROR")
        if isinstance(duration_sec, bool) or not math.isfinite(float(duration_sec)) or float(duration_sec) <= 0:
            raise _FridaFailure(f"Invalid duration_sec {duration_sec!r}.", "FRIDA_ERROR")
        dur = min(float(duration_sec), _CORE_FRIDA_MAX_DURATION_SEC)
        dev, dev_name = _frida_get_device(settings, device)

        messages = []
        errors = []

        def _on_msg(msg: dict, _data: Any) -> None:
            if not isinstance(msg, dict):
                return
            if msg.get("type") == "error":
                errors.append(str(msg.get("description") or msg))
            elif len(messages) < _CORE_FRIDA_MAX_CAPTURE_EVENTS:
                messages.append(msg.get("payload") if msg.get("type") == "send" else msg)

        if spawn:
            spawned_pid = dev.spawn([str(target)])
            session = dev.attach(spawned_pid)
        else:
            session = dev.attach(_frida_target_arg(target))
        script = session.create_script(code_text)
        script.on("message", _on_msg)
        script.load()
        if spawned_pid is not None:
            dev.resume(spawned_pid)
        time.sleep(dur)
        return {"success": True, "result": {"device": dev_name, "target": str(target), "message_count": len(messages), "messages": messages, "errors": errors}}
    except _FridaFailure as exc:
        return _frida_error(str(exc), code=exc.code)
    except Exception as exc:  # noqa: BLE001
        return _frida_error(f"Custom Frida script failed: {exc}", code="FRIDA_ERROR")
    finally:
        for obj, meth in ((script, "unload"), (session, "detach")):
            if obj is not None:
                try:
                    getattr(obj, meth)()
                except Exception:  # noqa: BLE001
                    pass
        if spawned_pid is not None:
            try:
                dev.kill(spawned_pid)
            except Exception:  # noqa: BLE001
                pass


# ================= CPU Micro-Emulator Sandbox =================

EmuJsonArg = Annotated[str, BeforeValidator(_x64dbg_arguments_text)]


class _EmuFailure(Exception):
    """Typed failure inside the standalone bridge micro-emulator."""

    def __init__(self, message: str, code: str = "EMU_ERROR") -> None:
        super().__init__(message)
        self.code = code


def _emu_error(message: str, code: str = "EMU_ERROR") -> dict:
    return {"success": False, "error": {"code": code, "message": message}}


def _emu_config_section() -> dict:
    try:
        with open(KUNA_CONFIG_FILE, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, ValueError):
        raw = {}
    return raw.get("emu") if isinstance(raw, dict) and isinstance(raw.get("emu"), dict) else {}


def _emu_settings() -> dict:
    import math
    cfg = _emu_config_section()
    if "enabled" in cfg and cfg["enabled"] is not None:
        enabled = _kuna_truthy(cfg["enabled"])
    elif os.environ.get("GHYDRA_EMU") is not None:
        enabled = _kuna_truthy(os.environ.get("GHYDRA_EMU"))
    else:
        enabled = False

    raw_steps = cfg.get("max_steps") or os.environ.get("GHYDRA_EMU_MAX_STEPS") or _CORE_EMU_MAX_STEPS
    try:
        max_steps = max(1, min(int(raw_steps), _CORE_EMU_MAX_STEPS)) if not isinstance(raw_steps, bool) else _CORE_EMU_MAX_STEPS
    except (TypeError, ValueError):
        max_steps = _CORE_EMU_MAX_STEPS

    raw_t = cfg.get("timeout_sec") or os.environ.get("GHYDRA_EMU_TIMEOUT") or _CORE_EMU_MAX_TIMEOUT_SEC
    try:
        t_val = float(raw_t) if not isinstance(raw_t, bool) else _CORE_EMU_MAX_TIMEOUT_SEC
        timeout_sec = t_val if (math.isfinite(t_val) and 0 < t_val <= _CORE_EMU_MAX_TIMEOUT_SEC) else _CORE_EMU_MAX_TIMEOUT_SEC
    except (TypeError, ValueError):
        timeout_sec = _CORE_EMU_MAX_TIMEOUT_SEC

    backend = str(cfg.get("backend") or os.environ.get("GHYDRA_EMU_BACKEND") or "auto").strip().lower() or "auto"
    return {"enabled": enabled, "max_steps": max_steps, "timeout_sec": timeout_sec, "backend": backend}


def _emu_check_available() -> dict:
    import importlib
    backends = {}
    for name in ("unicorn", "qiling", "capstone"):
        try:
            mod = importlib.import_module(name)
            backends[name] = {"available": True, "version": str(getattr(mod, "__version__", "unknown"))}
        except Exception as exc:  # noqa: BLE001
            backends[name] = {"available": False, "detail": str(exc)}
    ok = bool(backends["unicorn"]["available"])
    return {
        "available": ok,
        "backends": backends,
        "detail": (
            f"unicorn {backends['unicorn'].get('version')}"
            if ok
            else "unicorn Python package unavailable; install with `pip install unicorn`"
        ),
    }


def _emu_uc_arch_mode(uc_mod, arch_info: dict) -> tuple[int, int]:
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
            return uc_mod.UC_ARCH_RISCV, (uc_mod.UC_MODE_RISCV32 if canon == "riscv32" else uc_mod.UC_MODE_RISCV64)
    except AttributeError as exc:
        raise _EmuFailure(f"Unicorn build missing constants for {canon!r}: {exc}", "EMU_UNSUPPORTED_ARCH") from exc
    raise _EmuFailure(f"Unsupported architecture {canon!r}.", "EMU_UNSUPPORTED_ARCH")


def _emu_reg_const(uc_mod, arch_canon: str, reg_name: str):
    import importlib
    r_up = reg_name.strip().upper()
    mapping = {
        "x86": ("unicorn.x86_const", "UC_X86_REG_"),
        "x86_64": ("unicorn.x86_const", "UC_X86_REG_"),
        "arm": ("unicorn.arm_const", "UC_ARM_REG_"),
        "arm_thumb": ("unicorn.arm_const", "UC_ARM_REG_"),
        "arm64": ("unicorn.arm64_const", "UC_ARM64_REG_"),
        "mips32": ("unicorn.mips_const", "UC_MIPS_REG_"),
        "mips64": ("unicorn.mips_const", "UC_MIPS_REG_"),
        "riscv32": ("unicorn.riscv_const", "UC_RISCV_REG_"),
        "riscv64": ("unicorn.riscv_const", "UC_RISCV_REG_"),
    }
    mod_name, prefix = mapping.get(arch_canon, ("", ""))
    if not mod_name:
        return None
    try:
        c_mod = importlib.import_module(mod_name)
    except Exception:  # noqa: BLE001
        c_mod = uc_mod
    return getattr(c_mod, f"{prefix}{r_up}", getattr(uc_mod, f"{prefix}{r_up}", None))


def _emu_page_align(addr: int, size: int) -> tuple[int, int]:
    page = 0x1000
    a_start = addr & ~(page - 1)
    a_end = (addr + max(1, size) + page - 1) & ~(page - 1)
    return a_start, a_end - a_start


def _emu_execute(
    code_hex: str,
    arch: str,
    base_addr: str,
    *,
    end_addr: str = "",
    regs_json: str = "",
    mem_writes_json: str = "",
    args_json: str = "",
    max_steps: int = 10000,
    timeout_sec: float = 5.0,
    watch_regs: Optional[list] = None,
) -> dict:
    import importlib
    cfg = _emu_settings()
    if not cfg["enabled"]:
        raise _EmuFailure(
            'Micro-emulator integration is disabled. Set GHYDRA_EMU=1 or {"emu": {"enabled": true}} in ~/.ghydra/config.json.',
            "EMU_DISABLED",
        )
    try:
        req = _core_emu_validate_request(
            code_hex,
            arch,
            base_addr,
            end_addr=end_addr or None,
            regs=regs_json or None,
            mem_writes=mem_writes_json or None,
            args=args_json or None,
            max_steps=min(int(max_steps), int(cfg["max_steps"])) if not isinstance(max_steps, bool) else max_steps,
            timeout_sec=min(float(timeout_sec), float(cfg["timeout_sec"])) if not isinstance(timeout_sec, bool) else timeout_sec,
        )
    except ValueError as exc:
        msg = str(exc)
        raise _EmuFailure(msg, "EMU_UNSUPPORTED_ARCH" if "Unsupported" in msg else "EMU_ERROR") from exc

    try:
        uc_mod = importlib.import_module("unicorn")
    except Exception as exc:  # noqa: BLE001
        raise _EmuFailure(
            f"Unicorn engine is not installed ({exc}); install with `pip install unicorn`.",
            "EMU_MISSING",
        ) from exc

    uc_arch, uc_mode = _emu_uc_arch_mode(uc_mod, req["arch"])
    canon = req["arch"]["arch"]
    ptr_size = req["arch"]["ptr_size"]
    endian_str = "big" if req["arch"]["endian"] == "be" else "little"
    try:
        mu = uc_mod.Uc(uc_arch, uc_mode)
    except Exception as exc:  # noqa: BLE001
        raise _EmuFailure(f"Failed to initialize Unicorn VM for {canon}: {exc}", "EMU_ERROR") from exc

    mapped = []

    def _ensure_mapped(addr: int, size: int) -> None:
        p_s, p_len = _emu_page_align(addr, size)
        cur = p_s
        while cur < p_s + p_len:
            if not any(ms <= cur < me for ms, me in mapped):
                mu.mem_map(cur, 0x1000)
                mapped.append((cur, cur + 0x1000))
            cur += 0x1000

    base_ea = req["base_addr"]
    code_bytes = req["code_bytes"]
    _ensure_mapped(base_ea, max(len(code_bytes), 0x1000))
    mu.mem_write(base_ea, code_bytes)

    _ensure_mapped(_CORE_EMU_DEFAULT_STACK_ADDR, _CORE_EMU_DEFAULT_STACK_SIZE)
    _ensure_mapped(_CORE_EMU_RETURN_SENTINEL, 0x1000)
    sp_top = _CORE_EMU_DEFAULT_STACK_ADDR + _CORE_EMU_DEFAULT_STACK_SIZE - 0x200
    sp_id = _emu_reg_const(uc_mod, canon, req["cc"]["sp_reg"])
    if sp_id is not None:
        mu.reg_write(sp_id, sp_top)

    if canon in ("x86", "x86_64"):
        sp_top -= ptr_size
        mu.mem_write(sp_top, _CORE_EMU_RETURN_SENTINEL.to_bytes(ptr_size, endian_str))
        if sp_id is not None:
            mu.reg_write(sp_id, sp_top)
    elif req["cc"]["lr_reg"]:
        lr_id = _emu_reg_const(uc_mod, canon, req["cc"]["lr_reg"])
        if lr_id is not None:
            mu.reg_write(lr_id, _CORE_EMU_RETURN_SENTINEL)

    for reg in req["mem_writes"]:
        _ensure_mapped(reg["address"], len(reg["bytes"]))
        mu.mem_write(reg["address"], reg["bytes"])

    heap_cur = _CORE_EMU_DEFAULT_HEAP_ADDR
    alloc_bufs = []
    arg_vals = []
    for arg in req["args"]:
        if isinstance(arg, int) and not isinstance(arg, bool):
            arg_vals.append(int(arg))
        elif isinstance(arg, str):
            blob = arg.encode("utf-8") + b"\x00"
            _ensure_mapped(heap_cur, max(len(blob), 0x100))
            mu.mem_write(heap_cur, blob)
            alloc_bufs.append((heap_cur, max(len(blob), 0x100)))
            arg_vals.append(heap_cur)
            heap_cur += 0x1000
        elif isinstance(arg, dict):
            raw_hex = arg.get("bytes") or arg.get("data_hex") or ""
            bdata = bytes.fromhex(str(raw_hex).replace("0x", "").strip()) if raw_hex else b""
            olen = max(len(bdata), int(arg.get("out_len") or 256))
            _ensure_mapped(heap_cur, olen)
            if bdata:
                mu.mem_write(heap_cur, bdata)
            alloc_bufs.append((heap_cur, olen))
            arg_vals.append(heap_cur)
            heap_cur += max(0x1000, ((olen + 0xFFF) & ~0xFFF))
        else:
            pv = _core_emu_parse_ea(arg)
            arg_vals.append(pv if pv is not None else 0)

    arg_regs = req["cc"]["arg_regs"]
    for idx, val in enumerate(arg_vals):
        if idx < len(arg_regs):
            rid = _emu_reg_const(uc_mod, canon, arg_regs[idx])
            if rid is not None:
                mu.reg_write(rid, val)
        elif req["cc"]["stack_args"]:
            off = (idx - len(arg_regs) + 1) * ptr_size
            mu.mem_write(sp_top + off, val.to_bytes(ptr_size, endian_str))

    for rn, rv in req["regs"].items():
        rid = _emu_reg_const(uc_mod, canon, rn)
        if rid is not None:
            mu.reg_write(rid, rv)

    watch_list = [str(w).strip().lower() for w in (watch_regs or []) if str(w).strip()]
    watch_ids = {w: _emu_reg_const(uc_mod, canon, w) for w in watch_list}
    steps = 0
    stop_reason = "completed"
    dirty_pages = {}
    trace_rows = []
    deadline = time.monotonic() + req["timeout_sec"]

    def _code_hook(uc_inst, addr, size, _ud):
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
            snap = {"pc": hex(addr)}
            for wn, wid in watch_ids.items():
                if wid is not None:
                    try:
                        snap[wn] = hex(uc_inst.reg_read(wid))
                    except Exception:  # noqa: BLE001
                        pass
            trace_rows.append(snap)
        if addr == _CORE_EMU_RETURN_SENTINEL:
            stop_reason = "returned"
            uc_inst.emu_stop()

    def _mem_hook(_uc_inst, _acc, addr, size, _val, _ud):
        if size <= 0:
            return
        ps, plen = _emu_page_align(addr, size)
        cur = ps
        while cur < ps + plen:
            old = dirty_pages.get(cur)
            lo = max(cur, addr) if old is None else min(old[0], max(cur, addr))
            hi = min(cur + 0x1000, addr + size) if old is None else max(old[1], min(cur + 0x1000, addr + size))
            dirty_pages[cur] = (lo, hi)
            cur += 0x1000

    mu.hook_add(getattr(uc_mod, "UC_HOOK_CODE", 4), _code_hook)
    mu.hook_add(getattr(uc_mod, "UC_HOOK_MEM_WRITE", 2048), _mem_hook)
    stop_ea = req["end_addr"] if req["end_addr"] is not None else (base_ea + len(code_bytes))
    start_pc = (base_ea | 1) if canon == "arm_thumb" else base_ea
    fault_detail = ""
    try:
        mu.emu_start(start_pc, stop_ea, timeout=int(req["timeout_sec"] * 1_000_000), count=req["max_steps"])
    except Exception as exc:  # noqa: BLE001
        stop_reason = "fault"
        fault_detail = str(exc)

    ret_name = req["cc"]["ret_reg"]
    ret_id = _emu_reg_const(uc_mod, canon, ret_name)
    ret_val = hex(mu.reg_read(ret_id)) if ret_id is not None else None
    pc_id = _emu_reg_const(uc_mod, canon, req["cc"]["pc_reg"])
    final_pc = hex(mu.reg_read(pc_id)) if pc_id is not None else None

    reg_snap = {}
    for rn in sorted(set([ret_name, req["cc"]["sp_reg"], req["cc"]["pc_reg"], *req["regs"].keys(), *watch_list])):
        rid = _emu_reg_const(uc_mod, canon, rn)
        if rid is not None:
            try:
                reg_snap[rn] = hex(mu.reg_read(rid))
            except Exception:  # noqa: BLE001
                pass

    dirty_regions = []
    mem_blobs = {}
    for ps in sorted(dirty_pages):
        lo, hi = dirty_pages[ps]
        try:
            blob = bytes(mu.mem_read(lo, min(max(1, hi - lo), 4096)))
        except Exception:  # noqa: BLE001
            blob = b""
        mem_blobs[hex(lo)] = blob
        dirty_regions.append({"address": hex(lo), "size": len(blob), "hex_preview": blob[:64].hex()})
    for ba, blen in alloc_bufs:
        try:
            mem_blobs.setdefault(hex(ba), bytes(mu.mem_read(ba, min(blen, 4096))))
        except Exception:  # noqa: BLE001
            pass

    result = {
        "arch": canon,
        "base_addr": hex(base_ea),
        "final_pc": final_pc,
        "stop_reason": stop_reason,
        "fault": fault_detail or None,
        "steps": steps,
        "return_reg": ret_name,
        "return_value": ret_val,
        "registers": reg_snap,
        "dirty_regions": dirty_regions[:50],
        "decoded_strings": _core_emu_extract_readable_strings(mem_blobs),
        "trace": trace_rows,
    }
    result["summary"] = _core_emu_summarize_result(result)
    return result


def _emu_read_ghidra_slice(ghidra_port: int, address: str, max_bytes: int) -> tuple[str, str, str, str]:
    prog = safe_get(ghidra_port, "program")
    if not isinstance(prog, dict) or prog.get("success") is False or prog.get("error"):
        raise _EmuFailure("Failed to read Ghidra /program metadata.", "EMU_ERROR")
    pinfo = prog.get("result") if isinstance(prog.get("result"), dict) else prog
    lang = str(pinfo.get("languageId") or pinfo.get("architecture") or "").strip()
    if not lang:
        raise _EmuFailure("Ghidra /program did not report languageId.", "EMU_UNSUPPORTED_ARCH")

    fn_resp = safe_get(ghidra_port, f"functions/{quote(str(address), safe='')}")
    fn_info = fn_resp.get("result") if isinstance(fn_resp, dict) and isinstance(fn_resp.get("result"), dict) else (fn_resp if isinstance(fn_resp, dict) else {})
    fn_name = str(fn_info.get("name") or address)
    fn_addr = str(fn_info.get("address") or address)
    ea = _core_emu_parse_ea(fn_addr)
    if ea is None:
        raise _EmuFailure(f"Invalid Ghidra function address {fn_addr!r}.", "EMU_ERROR")
    raw_sz = fn_info.get("size")
    fn_size = int(raw_sz) if isinstance(raw_sz, int) and not isinstance(raw_sz, bool) and raw_sz > 0 else int(max_bytes)
    read_len = max(16, min(fn_size, int(max_bytes)))

    mem = safe_get(ghidra_port, "memory/read", {"address": hex(ea), "length": read_len})
    minfo = mem.get("result") if isinstance(mem, dict) and isinstance(mem.get("result"), dict) else (mem if isinstance(mem, dict) else {})
    hex_str = str(minfo.get("hexBytes") or minfo.get("hex") or minfo.get("bytes") or "").strip()
    if not hex_str:
        raise _EmuFailure(f"Ghidra /memory/read returned no bytes at {hex(ea)}.", "EMU_ERROR")
    return lang, hex(ea), fn_name, hex_str


@mcp.tool()
@text_output
def emu_status() -> dict:
    """Check micro-emulator configuration and Unicorn/Qiling/Capstone availability.

    Returns:
        dict: Resolved emulator settings and installed Python backend details
    """
    return {"success": True, "result": {"config": _emu_settings(), "backend": _emu_check_available()}}


@mcp.tool()
@text_output
def emu_run(
    code_hex: str,
    arch: str,
    base_addr: str,
    end_addr: str = "",
    regs_json: EmuJsonArg = "",
    mem_writes_json: EmuJsonArg = "",
    args_json: EmuJsonArg = "",
    max_steps: int = 10000,
    timeout_sec: float = 5.0,
) -> dict:
    """Emulate a raw machine-code hex slice in an isolated Unicorn VM (opt-in required).

    Args:
        code_hex: Hex-encoded machine code bytes
        arch: Architecture ('x86_64', 'arm64', 'arm_thumb', ...) or Ghidra languageId
        base_addr: Base hex address to map code slice
        end_addr: Optional stop hex address
        regs_json: Optional JSON object mapping register names to initial hex/int values
        mem_writes_json: Optional JSON array of {address, data_hex/text/size} pre-populated memory blocks
        args_json: Optional JSON array of calling-convention arguments (ints, strings, buffer specs)
        max_steps: Instruction step cap (default: 10000, max: 100000)
        timeout_sec: Wall-clock timeout in seconds (default: 5.0, max: 10.0)

    Returns:
        dict: Stop reason, steps, final registers, dirty memory regions, and extracted ASCII/UTF-16LE strings
    """
    try:
        res = _emu_execute(
            code_hex, arch, base_addr,
            end_addr=end_addr, regs_json=regs_json, mem_writes_json=mem_writes_json,
            args_json=args_json, max_steps=max_steps, timeout_sec=timeout_sec,
        )
        return {"success": True, "result": res}
    except _EmuFailure as exc:
        return _emu_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def emu_function(
    address: str,
    args_json: EmuJsonArg = "",
    regs_json: EmuJsonArg = "",
    mem_writes_json: EmuJsonArg = "",
    max_bytes: int = 4096,
    max_steps: int = 20000,
    timeout_sec: float = 5.0,
    apply_comment: bool = False,
    port: int | None = None,
) -> dict:
    """Emulate a Ghidra function slice in Unicorn to recover decrypted strings and return values.

    Args:
        address: Function address in the active Ghidra program
        args_json: Optional JSON array of calling-convention arguments
        regs_json: Optional JSON object of initial registers
        mem_writes_json: Optional JSON array of extra memory regions to populate
        max_bytes: Maximum instruction bytes to read from Ghidra (default: 4096)
        max_steps: Maximum emulation steps (default: 20000)
        timeout_sec: Wall-clock timeout in seconds (default: 5.0)
        apply_comment: Write recovered return value and strings back as a Ghidra comment
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Emulation output, recovered strings, and comment application status
    """
    try:
        cfg = _emu_settings()
        if not cfg["enabled"]:
            raise _EmuFailure(
                'Micro-emulator integration is disabled. Set GHYDRA_EMU=1 or {"emu": {"enabled": true}} in ~/.ghydra/config.json.',
                "EMU_DISABLED",
            )
        ghidra_port = _get_instance_port(port)
        lang, fn_addr, fn_name, hex_str = _emu_read_ghidra_slice(ghidra_port, address, max_bytes)
        res = _emu_execute(
            hex_str, lang, fn_addr,
            regs_json=regs_json, mem_writes_json=mem_writes_json, args_json=args_json,
            max_steps=max_steps, timeout_sec=timeout_sec,
        )
        res["function"] = fn_name
        res["language_id"] = lang
        applied = False
        if apply_comment:
            strs = [s["text"] for s in (res.get("decoded_strings") or [])[:5]]
            note = f"Emu ({res['stop_reason']}, {res['steps']} steps): ret={res.get('return_value')}"
            if strs:
                note += f" | strings={strs!r}"
            pr = safe_patch(ghidra_port, f"functions/{quote(fn_addr, safe='')}", {"comment": note})
            applied = isinstance(pr, dict) and pr.get("success", True) is not False and not pr.get("error")
        res["comment_applied"] = applied
        return {"success": True, "result": res}
    except _EmuFailure as exc:
        return _emu_error(str(exc), code=exc.code)


@mcp.tool()
@text_output
def emu_trace_values(
    address: str,
    watch_regs_csv: str = "",
    regs_json: EmuJsonArg = "",
    max_bytes: int = 4096,
    max_steps: int = 10000,
    timeout_sec: float = 5.0,
    port: int | None = None,
) -> dict:
    """Trace register state transitions per instruction across a Ghidra function slice.

    Args:
        address: Starting hex address in the active Ghidra program
        watch_regs_csv: Comma-separated register names to record (default: ABI return + arg regs)
        regs_json: Optional JSON object of initial registers
        max_bytes: Maximum instruction bytes to fetch from Ghidra (default: 4096)
        max_steps: Maximum instruction steps (default: 10000)
        timeout_sec: Wall-clock timeout in seconds (default: 5.0)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Instruction trace table of PC and watched registers plus final state
    """
    try:
        cfg = _emu_settings()
        if not cfg["enabled"]:
            raise _EmuFailure(
                'Micro-emulator integration is disabled. Set GHYDRA_EMU=1 or {"emu": {"enabled": true}} in ~/.ghydra/config.json.',
                "EMU_DISABLED",
            )
        ghidra_port = _get_instance_port(port)
        lang, fn_addr, fn_name, hex_str = _emu_read_ghidra_slice(ghidra_port, address, max_bytes)
        cc = _core_emu_calling_convention_for(lang)
        watch = [w.strip() for w in str(watch_regs_csv or "").split(",") if w.strip()] or [cc["ret_reg"], *cc["arg_regs"][:3]]
        res = _emu_execute(
            hex_str, lang, fn_addr,
            regs_json=regs_json, max_steps=max_steps, timeout_sec=timeout_sec, watch_regs=watch,
        )
        res["function"] = fn_name
        res["watched_registers"] = watch
        return {"success": True, "result": res}
    except _EmuFailure as exc:
        return _emu_error(str(exc), code=exc.code)


# ================= Project Management =================

@mcp.tool()
@text_output
def project_info(port: int | None = None) -> dict:
    """Get information about the currently open Ghidra project

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Project information including name, location, file counts
    """
    port = _get_instance_port(port)
    response = safe_get(port, "project")
    return simplify_response(response)


@mcp.tool()
@text_output
def project_list_files(folder: str = "/", recursive: bool = True,
                       offset: int = 0, limit: int = 100, port: int | None = None) -> dict:
    """List files in the current Ghidra project

    Args:
        folder: Folder path to list (default: "/")
        recursive: Recursively list all files (default: True)
        offset: Pagination offset (default: 0)
        limit: Maximum number of items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of project files and folders
    """
    port = _get_instance_port(port)

    params = {
        "folder": folder,
        "recursive": str(recursive).lower(),
        "offset": str(offset),
        "limit": str(limit)
    }

    response = safe_get(port, "project/files", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def project_open_file(path: str, port: int | None = None) -> dict:
    """Open a file from the project in CodeBrowser

    This will open the file in a new CodeBrowser window, creating a new instance.
    Use instances_discover after opening to find the new instance port.

    Args:
        path: Path to the file in the project (e.g., "/malware.exe")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Result of the open operation with instructions to discover new instance
    """
    port = _get_instance_port(port)

    data = {"path": path}
    response = safe_post(port, "project/open", data)
    return simplify_response(response)


@mcp.tool()
@text_output
def projects_list(port: int | None = None) -> dict:
    """List projects visible to the plugin context

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of projects
    """
    port = _get_instance_port(port)
    response = safe_get(port, "projects")
    return simplify_response(response)


@mcp.tool()
@text_output
def projects_get(name: str, port: int | None = None) -> dict:
    """Get a project by name

    Args:
        name: Project name
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Project details
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    response = safe_get(port, f"projects/{quote(name)}")
    return simplify_response(response)


@mcp.tool()
@text_output
def programs_list(project: str | None = None, offset: int = 0, limit: int = 100,
                  name_contains: str | None = None, port: int | None = None) -> dict:
    """List programs in the current project context

    Args:
        project: Optional project name filter
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        name_contains: Optional substring filter on the program name
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of programs
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    if project:
        params["project"] = project
    if name_contains:
        params["name_contains"] = name_contains
    response = safe_get(port, "programs", params)
    return simplify_response(response)


@mcp.tool()
@text_output
def programs_get(program_id: str = "current", port: int | None = None) -> dict:
    """Get program details by program ID or 'current'

    Args:
        program_id: Program ID (e.g. 'MyProj:/sample.bin') or 'current'
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Program details
    """
    port = _get_instance_port(port)
    endpoint = "programs/current" if program_id == "current" else f"programs/{quote(program_id, safe='')}"
    response = safe_get(port, endpoint)
    return simplify_response(response)


@mcp.tool()
@text_output
def programs_overview(import_limit: int = 25, port: int | None = None) -> dict:
    """An overview of the loaded binary

    What it is, how it is laid out, how much is in it, and what it pulls
    in - the summary a triage pass starts from, instead of four calls.

    Args:
        import_limit: How many imports to list (default: 25)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The program, its segments, its counts and its imports
    """
    port = _get_instance_port(port)

    program = safe_get(port, "program")
    if not program.get("success", False):
        # The program is the part the caller asked for: without it there is
        # no overview to give.
        return program

    segments = safe_get(port, "segments")
    imports = safe_get(port, "symbols/imports", {"limit": import_limit})

    def _list_of(response: dict) -> list:
        payload = response.get("result")
        return payload if isinstance(payload, list) else []

    meta = imports.get("meta") or {}
    statistics = (program.get("result") or {}).get("statistics") or {}

    return {
        "success": True,
        "result": {
            "program": program.get("result") or {},
            "segments": _list_of(segments),
            "imports": _list_of(imports),
            "statistics": {
                "functions": statistics.get("functionCount"),
                "symbols": statistics.get("symbolCount"),
                "memoryBlocks": statistics.get("memoryBlockCount"),
                "imports": meta.get("total"),
            }
        }
    }


@mcp.tool()
@text_output
def programs_delete(program_id: str = "current", force: bool = False,
                    port: int | None = None) -> dict:
    """Delete/close a program by program ID or 'current'

    A program with unsaved changes is refused (409): the changes would be
    discarded silently. Save it with programs_save first, or close it with
    force=True to discard them on purpose.

    Args:
        program_id: Program ID or 'current'
        force: Close the program even when it has unsaved changes (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result
    """
    port = _get_instance_port(port)
    endpoint = "programs/current" if program_id == "current" else f"programs/{quote(program_id, safe='')}"
    params = {"force": "true"} if force else None
    response = safe_delete(port, endpoint, params)
    return simplify_response(response)


@mcp.tool()
@text_output
def program_undo_state(port: int | None = None) -> dict:
    """What the current program can undo and redo

    The names are the transactions of the analysis database, so they say what
    an undo would revert.

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: canUndo, canRedo, the name of the next undo and redo, and both stacks
    """
    port = _get_instance_port(port)
    response = safe_get(port, "program/undo-state")
    return simplify_response(response)


@mcp.tool()
@text_output
def program_undo(steps: int = 1, port: int | None = None) -> dict:
    """Undo transactions of the current program

    Args:
        steps: How many transactions to undo (default: 1)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The names of the transactions that were undone, and what can be
              undone and redone now
    """
    port = _get_instance_port(port)
    response = safe_post(port, "program/undo", {}, {"steps": str(steps)})
    return simplify_response(response)


@mcp.tool()
@text_output
def program_redo(steps: int = 1, port: int | None = None) -> dict:
    """Redo transactions of the current program

    Args:
        steps: How many transactions to redo (default: 1)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The names of the transactions that were redone, and what can be
              undone and redone now
    """
    port = _get_instance_port(port)
    response = safe_post(port, "program/redo", {}, {"steps": str(steps)})
    return simplify_response(response)


@mcp.tool()
@text_output
def programs_save(all: bool = False, port: int | None = None) -> dict:
    """Save the current program to the project (Ghidra's "Save")

    Persists analysis (renames, types, comments, etc.) so it survives a Ghidra restart.
    A program with no changes is a no-op (saved=false).

    Args:
        all: Save every open program with unsaved changes (default: just the current program)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Save result(s); saved=false means there were no unsaved changes
    """
    port = _get_instance_port(port)
    endpoint = "program/save?all=true" if all else "program/save"
    response = safe_post(port, endpoint, {})
    return simplify_response(response)


# Script tools
def _script_args_text(value: Any) -> Any:
    """A nested list arrives flattened from some MCP clients; take it back as text."""
    if isinstance(value, (list, tuple)):
        return json.dumps(list(value))
    return value


# The arguments of an ad-hoc script, as JSON text. The schema says string on
# purpose, the same way x64dbg_call and functions_batch_decompile do.
ScriptArgsText = Annotated[str, BeforeValidator(_script_args_text)]


def _parse_script_args(text: str | None) -> list[str]:
    """Script args from JSON text, a comma-separated list, or one bare value."""
    if text is None or text == "":
        return []
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        parsed = text
    if isinstance(parsed, list):
        return [str(item) for item in parsed]
    if isinstance(parsed, str) and "," in parsed:
        return [part.strip() for part in parsed.split(",") if part.strip()]
    return [str(parsed)]


@mcp.tool()
@text_output
def scripts_list(port: int | None = None) -> dict:
    """List Ghidra scripts available to run

    Requires the server started with script execution enabled
    (-Dghidra.dev.allowScripts=true or GHYDRA_ALLOW_SCRIPTS=1); otherwise returns 403.

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of scripts with name, path, category
    """
    port = _get_instance_port(port)
    return simplify_response(safe_get(port, "scripts"))


@mcp.tool()
@text_output
def scripts_run(name: str | None = None, source: str | None = None,
                args: ScriptArgsText | None = None,
                language: str | None = None, filename: str | None = None,
                port: int | None = None) -> dict:
    """Run a Ghidra script: an existing one by name, or ad-hoc Java/Python source.

    Use this for multi-stage or batch operations that would otherwise need many tool calls
    (e.g. mass rename, signature transfer). Provide EITHER name OR source.

    For ad-hoc source, choose the runtime explicitly: language="python" (or a .py
    filename) runs a temporary .py file with PyGhidra/Python 3 explicitly selected;
    language="java" (the default) runs a .java GhidraScript. Python 3 requires
    Ghidra launched via pyghidraRun, not just the installed extension.

    WARNING: this is arbitrary code execution. It requires the server started with
    -Dghidra.dev.allowScripts=true (or GHYDRA_ALLOW_SCRIPTS=1); otherwise returns 403.

    Args:
        name: Name of an existing script (e.g. "MyScript.java" or "Probe.py")
        source: Ad-hoc source. Java needs a full 'public class <Name> extends
            GhidraScript { public void run() {...} }'; Python 3 uses currentProgram
            directly and prints with println(...)/print(...).
        args: Script arguments as ONE piece of text: a JSON array like '["a","b"]'
            or a comma-separated list. A nested list is flattened by some clients.
        language: Runtime for ad-hoc source: "java" (default) or "python"/"python3".
        filename: Original source filename; a .py extension also selects Python 3.
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: result with script, output (captured println text), success, error
    """
    if not name and not source:
        return {
            "success": False,
            "error": {"code": "MISSING_PARAMETER", "message": "Either name or source is required"},
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    payload = {}
    if name:
        payload["name"] = name
    if source:
        payload["source"] = source
    parsed_args = _parse_script_args(args)
    if parsed_args:
        payload["args"] = parsed_args
    if language:
        payload["language"] = language
    if filename:
        payload["filename"] = filename
    return simplify_response(safe_post(port, "scripts/run", payload))


# ================= Analysis =================

# Capability triage (R4). This is a copy of ghydra/capabilities.py: the bridge
# ships as one standalone file and must not import the ghydra package.
# test_capabilities_summary.py asserts the two copies stay byte-for-byte in
# agreement, the same way the Kuna error taxonomies are kept in step.
#: Defined once, in the generated core (I1).
CAPABILITY_RULES = _CORE_CAPABILITY_RULES


def build_capability_report(program: object, imports: object, strings: object,
                            include_strings: bool = True) -> dict:
    """Compose the three envelopes into a ranked capability triage report.

    Delegates to the generated core (I1): the CLI and the bridge rank the same
    evidence with the same rules, so the two cannot disagree about a binary.
    """
    return _core_build_capability_report(program, imports, strings,
                                         include_strings)



_CAPABILITY_PAGE_LIMIT = 1000      # the server clamps every page to this
_CAPABILITY_MAX_PAGES = 20         # a bound the answer must still respect


def _collect_capability_items(port: int, endpoint: str,
                              total_expected: int | None = None) -> dict:
    """Every item of a listing, paged through the advertised total.

    The server clamps every page to 1000 items, so a single request only sees
    the first page: a binary with 5000 imports could have all of its matching
    evidence on page three and still get an empty capability report. This
    follows meta.total, with a page cap so a listing that never ends cannot
    hang the tool.
    """
    items: list = []
    offset = 0
    first = None
    for _page in range(_CAPABILITY_MAX_PAGES):
        response = safe_get(port, endpoint,
                            {"offset": offset, "limit": _CAPABILITY_PAGE_LIMIT})
        if first is None:
            first = response
        page = _core_cap_items(response)
        items.extend(page)
        meta = response.get("meta") if isinstance(response, dict) else None
        total = meta.get("total") if isinstance(meta, dict) else None
        if not page or len(page) < _CAPABILITY_PAGE_LIMIT:
            break
        if isinstance(total, int) and len(items) >= total:
            break
        offset += len(page)
    if first is not None and isinstance(first, dict) \
            and first.get("success") is False:
        return first  # the report says which part failed, never hides it
    return {"success": True, "result": items}


@mcp.tool()
@text_output
def analysis_capabilities_summary(include_strings: bool = True,
                                  port: int | None = None) -> dict:
    """Rank ATT&CK/MBC-style capability leads for the loaded binary, in one call.

    Composes the program, imported symbols and defined strings into a ranked
    list of techniques, each with the evidence (name and address) behind it.
    This is a triage lead for an analyst, never a verdict: a technique is only
    reported when an import or a string in the binary actually matches one of
    the rules, and nothing is inferred from a missing match.

    Args:
        include_strings: Include defined strings as evidence (default: True)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: program name, scan counts, ranked findings with evidence and
              confidence, and the list of endpoints that failed (if any).
    """
    port = _get_instance_port(port)
    program = safe_get(port, "program")
    imports = _collect_capability_items(port, "symbols/imports")
    strings = (_collect_capability_items(port, "strings")
               if include_strings else None)
    return build_capability_report(program, imports, strings, include_strings)


# Context pack (R3): generated from ghydra/core/contextpack.py (I1).
_CONTEXT_CHAR_PER_TOKEN = _CORE_CONTEXT_CHAR_PER_TOKEN

_CONTEXT_TEMPLATES = _CORE_CONTEXT_TEMPLATES


def _ctx_classify_question(question: str) -> str:
    """Delegates to the generated core (I1)."""
    return _core_context_classify(question)


def _ctx_tokens(text: str) -> int:
    """Delegates to the generated core (I1)."""
    return _core_context_tokens(text)


def build_context_pack(question: str, template: str, program: str,
                       sections: list, budget_tokens: int = 4000) -> dict:
    """Assemble the fetched sections into one budgeted dossier (R3).

    Delegates to the generated core (I1): the same budget arithmetic decides
    what the CLI and the bridge leave out, and why.
    """
    return _core_build_context_pack(question, template, program, sections,
                                    budget_tokens)

def _ctx_section(title: str, response, key: str = "result",
                 citations: tuple = ()) -> dict:
    """One pack section from an endpoint envelope, or a failure note."""
    if isinstance(response, dict) and response.get("success", False):
        payload = response.get(key)
        body = payload if isinstance(payload, str) else json.dumps(
            payload, ensure_ascii=False, default=str)
        return {"title": title, "body": body, "citations": list(citations)}
    code = ""
    if isinstance(response, dict):
        error = response.get("error") or {}
        code = str(error.get("code", "unavailable")) if isinstance(error, dict) else str(error)
    return {"title": title, "body": f"(unavailable: {code or 'no answer'})",
            "citations": []}


def _ctx_text(response, *keys) -> str:
    """Best-effort plain text out of an envelope's result."""
    if not isinstance(response, dict) or not response.get("success", False):
        return ""
    payload = response.get("result")
    if isinstance(payload, dict):
        for key in keys:
            if isinstance(payload.get(key), str) and payload[key]:
                return payload[key]
    return ""


@mcp.tool()
@text_output
def analysis_context_pack(question: str, address: str | None = None,
                          budget_tokens: int = 4000,
                          port: int | None = None) -> dict:
    """Answer one question about the binary in a single budgeted dossier

    An agent otherwise pays 10-20 calls to answer "what does this function do
    and who calls it". This tool composes the relevant endpoints into ONE
    ranked answer — decompiled code, references, context — with citable
    addresses, truncated to your token budget, and with an explicit list of
    what was omitted and why. Three question models are recognised (either
    language): "what does it do" (needs an address), "where does this data
    come from" (needs an address) and "what changed" (program fingerprint; a
    real diff needs two snapshots). Anything else gets the overview template.

    Args:
        question: The question, free-form, PT or EN (e.g. "o que faz esta
                  função?", "where is this data written?")
        address: The hex address the question is about (required by the
                 what-it-does and data-origin templates)
        budget_tokens: Approximate token budget for the answer (default: 4000)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The dossier — sections ranked by relevance, citations (every
              address mentioned), omissions with reasons, and the tokens used
    """
    template = _ctx_classify_question(question)

    if template in ("what_it_does", "data_origin") and not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": f"the '{template}' question needs the address of "
                           f"the function or data item it is about",
            },
        }

    port = _get_instance_port(port)

    program = safe_get(port, "program")
    program_name = ""
    if isinstance(program, dict) and isinstance(program.get("result"), dict):
        program_name = program["result"].get("name") or ""

    sections = []
    if template == "what_it_does":
        resolved = quote(address)
        info = safe_get(port, f"functions/{resolved}")
        sections.append(_ctx_section(
            "function", info, citations=(address,)))
        decompile = safe_get(port, f"functions/{resolved}/decompile")
        code = _ctx_text(decompile, "ccode", "decompilation", "decompiled",
                         "code", "implementation")
        sections.append(_ctx_section(
            "decompilation", decompile if not code else
            {"success": True, "result": code},
            citations=(address,)))
        sections.append(_ctx_section(
            "callers", safe_get(port, f"analysis/callers/{resolved}",
                                {"limit": 10})))
        sections.append(_ctx_section(
            "callees", safe_get(port, f"analysis/callees/{resolved}",
                                {"limit": 10})))
    elif template == "data_origin":
        resolved = quote(address)
        sections.append(_ctx_section(
            "address context",
            safe_get(port, f"inspect/address/{resolved}"),
            citations=(address,)))
        sections.append(_ctx_section(
            "references to it",
            safe_get(port, "xrefs", {"to_addr": address, "limit": 50})))
    elif template == "what_changed":
        sections.append(_ctx_section("program", program))
        sections.append(_ctx_section(
            "segments", safe_get(port, "segments", {"limit": 50})))
        sections.append({
            "title": "how to diff",
            "body": "A change diff needs two fingerprints: keep this pack, "
                    "re-ask after your edits, and compare the statistics and "
                    "segments above.",
            "citations": [],
        })
    else:  # overview
        sections.append(_ctx_section("program", program))
        sections.append(_ctx_section(
            "segments", safe_get(port, "segments", {"limit": 50})))
        sections.append(_ctx_section(
            "imports", safe_get(port, "symbols/imports", {"limit": 100})))

    return build_context_pack(question, template, program_name,
                              sections, budget_tokens)


@mcp.tool()
@text_output
def analysis_status(port: int | None = None) -> dict:
    """Get analysis status for the current program

    Args:
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Analysis status including whether analysis is running
    """
    port = _get_instance_port(port)
    response = safe_get(port, "analysis/status")
    return simplify_response(response)


def _analysis_run_legacy(background: bool = True, port: int | None = None) -> dict:
    """Legacy helper retained for backward compatibility inside this module."""
    return analysis_run(port=port, background=background)


# ================= Inspect =================

@mcp.tool()
@text_output
def inspect_address(address: str, port: int | None = None) -> dict:
    """Say what an address is, in one call

    An agent that lands on an address has to ask four questions: what is
    called here, what function is it in, what does it hold, and who refers
    to it. This answers all four at once.

    Args:
        address: The address in hex format (e.g. "0x140001008")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The symbol, the containing function, the data, the instruction,
              the comments and the references on both sides of the address
    """
    if not address:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "The address parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)

    response = safe_get(port, f"inspect/address/{quote(address)}")
    return simplify_response(response)


# ================= Classes, Symbols, Segments, Namespaces, Variables, DataTypes =================

@mcp.tool()
@text_output
def classes_list(offset: int = 0, limit: int = 100, port: int | None = None) -> dict:
    """List classes and namespaces in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of classes with pagination
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    response = safe_get(port, "classes", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def symbols_list(offset: int = 0, limit: int = 100, count: bool = True,
                port: int | None = None) -> dict:
    """List all symbols in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        count: Compute the total (default True); false skips the counting scan (I10)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of symbols with name, address, type, and namespace
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit,
              "count": "true" if count else "false"}
    response = safe_get(port, "symbols", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def symbols_imports(offset: int = 0, limit: int = 100, port: int | None = None) -> dict:
    """List imported symbols (external function references)

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of imported symbols with name and address
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    response = safe_get(port, "symbols/imports", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def symbols_exports(offset: int = 0, limit: int = 100, port: int | None = None) -> dict:
    """List exported symbols

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of exported symbols with name and address
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    response = safe_get(port, "symbols/exports", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def segments_list(offset: int = 0, limit: int = 100, name: str | None = None, port: int | None = None) -> dict:
    """List memory segments/blocks with permissions

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        name: Filter segments by name substring (optional)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of segments with name, address range, size, and RWX permissions
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    if name:
        params["name"] = name
    response = safe_get(port, "segments", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def namespaces_list(offset: int = 0, limit: int = 100, port: int | None = None) -> dict:
    """List namespaces in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of namespace names
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    response = safe_get(port, "namespaces", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def variables_list(offset: int = 0, limit: int = 100, search: str | None = None,
                   global_only: bool = False, source: str = "database", port: int | None = None) -> dict:
    """List variables in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        search: Filter variables by name (optional)
        global_only: Only show global variables (default: False)
        source: Local-variable source. "database" (default) reads committed locals/params
            directly from the program DB - cheap, complete, exactly paginated (the "all
            locals" view). "decompiler" runs the decompiler per function to surface inferred
            locals - richer but slow and approximately paginated.
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of variables with name, address, type, and data type
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    if search:
        params["search"] = search
    if global_only:
        params["global_only"] = "true"
    if source and source != "database":
        params["source"] = source
    response = safe_get(port, "variables", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", simplified.get("total_estimate", len(simplified.get("result", []))))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def datatypes_list(offset: int = 0, limit: int = 100, category: str | None = None,
                   kind: str | None = None, port: int | None = None) -> dict:
    """List data types defined in the program

    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        category: Filter by category path (optional)
        kind: Filter by kind: "struct", "enum", or "union" (optional)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: List of data types with name, kind, category, and size
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit}
    if category:
        params["category"] = category
    if kind:
        params["kind"] = kind
    response = safe_get(port, "datatypes", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def datatypes_search(name: str, offset: int = 0, limit: int = 100, port: int | None = None) -> dict:
    """Search for data types by name

    Args:
        name: Data type name to search for
        offset: Pagination offset (default: 0)
        limit: Maximum items to return (default: 100)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Matching data types
    """
    port = _get_instance_port(port)
    params = {"offset": offset, "limit": limit, "name": name}
    response = safe_get(port, "datatypes", params)
    simplified = simplify_response(response)
    if isinstance(simplified, dict) and "error" not in simplified:
        simplified.setdefault("size", len(simplified.get("result", [])))
        simplified.setdefault("offset", offset)
        simplified.setdefault("limit", limit)
    return simplified


@mcp.tool()
@text_output
def datatypes_create_struct(name: str, category: str = "/", fields: list | None = None,
                            port: int | None = None) -> dict:
    """Create a struct datatype

    Args:
        name: Struct name
        category: Category path (default: '/')
        fields: Optional list of field objects, each with 'name', 'type', and optionally 'size', 'offset', 'comment'
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Created datatype info
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    payload = {"name": name, "category": category}
    if fields:
        payload["fields"] = fields
    response = safe_post(port, "datatypes/struct", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def datatypes_create_enum(name: str, size: int = 4, category: str = "/", values: dict | None = None,
                          port: int | None = None) -> dict:
    """Create an enum datatype

    Args:
        name: Enum name
        size: Enum storage size in bytes (default: 4)
        category: Category path (default: '/')
        values: Optional dict mapping enum value names to integer values, e.g. {"VALUE_A": 0, "VALUE_B": 1}
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Created datatype info
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    payload = {"name": name, "size": size, "category": category}
    if values:
        payload["values"] = values
    response = safe_post(port, "datatypes/enum", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def datatypes_create_union(name: str, category: str = "/", fields: list | None = None,
                           port: int | None = None) -> dict:
    """Create a union datatype

    Args:
        name: Union name
        category: Category path (default: '/')
        fields: Optional list of field objects, each with 'name', 'type', and optionally 'size', 'comment'
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Created datatype info
    """
    if not name:
        return {
            "success": False,
            "error": {
                "code": "MISSING_PARAMETER",
                "message": "name parameter is required"
            },
            "timestamp": int(time.time() * 1000)
        }

    port = _get_instance_port(port)
    payload = {"name": name, "category": category}
    if fields:
        payload["fields"] = fields
    response = safe_post(port, "datatypes/union", payload)
    return simplify_response(response)


# ================= CFG, Pcode, and Raw Image (fork-specific) =================

@mcp.tool()
@text_output
def functions_get_cfg(name: str | None = None, address: str | None = None,
                      port: int | None = None) -> dict:
    """Get control flow graph (basic blocks and edges) for a function

    Args:
        name: Function fully-qualified name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Contains blocks (start, end, size) and edges (from, to, type)
    """
    if not name and not address:
        return _missing_param("Either name or address parameter is required")

    port = _get_instance_port(port)
    if address:
        response = safe_get(port, f"functions/{address}/cfg")
    else:
        response = safe_get(port, f"functions/by-name/{quote(name)}/cfg")
    return simplify_response(response)


@mcp.tool()
@text_output
def functions_get_pcode(name: str | None = None, address: str | None = None,
                        port: int | None = None) -> dict:
    """Get pcode operations (low-level IR) for a function

    Pcode is Ghidra's intermediate representation - useful for understanding
    data flow, identifying obfuscated patterns, and tracing CFF state machines.

    Args:
        name: Function fully-qualified name (mutually exclusive with address)
        address: Function address in hex format (mutually exclusive with name)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Contains list of pcode operations with address, opcode, output, inputs
    """
    if not name and not address:
        return _missing_param("Either name or address parameter is required")

    port = _get_instance_port(port)
    if address:
        response = safe_get(port, f"functions/{address}/pcode")
    else:
        response = safe_get(port, f"functions/by-name/{quote(name)}/pcode")
    return simplify_response(response)


@mcp.tool()
@text_output
def raw_image_define(address: str, width: int, height: int,
                     format: str = "RGB565", endian: str = "little",
                     port: int | None = None) -> dict:
    """Define a raw image at the specified address for inline Listing rendering

    Creates a RawImage data type at the address with the given dimensions and pixel format.
    The image will render inline in Ghidra's Listing view.

    Supported formats: RGB565, RGB888, ARGB8888, RGB332, ARGB4444,
                       1bpp, 2bpp, 4bpp, 8bpp (grayscale variants)

    Args:
        address: Memory address in hex format where the raw image data starts
        width: Image width in pixels
        height: Image height in pixels
        format: Pixel format (default: "RGB565")
        endian: Byte order - "little" or "big" (default: "little")
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Operation result with confirmation
    """
    if not address:
        return _missing_param("Address parameter is required")
    if width <= 0 or height <= 0:
        return {"success": False, "error": {"code": "INVALID_DIMENSIONS",
                "message": "Width and height must be positive integers"},
                "timestamp": int(time.time() * 1000)}

    port = _get_instance_port(port)
    payload = {
        "address": address,
        "width": width,
        "height": height,
        "format": format,
        "endian": endian,
    }
    response = safe_post(port, "raw-image/define", payload)
    return simplify_response(response)


@mcp.tool()
@text_output
def raw_image_cleanup(address: str = "", all: bool = False,
                      port: int | None = None) -> dict:
    """Remove RawImage data items created by raw_image_define

    Clears the RawImage data at one address, or every RawImage in the program with all=True.
    Clearing a code unit leaves the underlying bytes undefined again. Idempotent: cleaning up
    when nothing is defined is not an error and reports removed=0.

    Collection and clearing run in a single transaction, so a failure part-way through a
    whole-program sweep rolls back everything.

    Args:
        address: Address of the raw image to clear. Ignored when all=True.
        all: If True, clear every RawImage data item in the program (default: False)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Counts of what was cleared — mode, removed, bytes, and the addresses removed
    """
    if not all and not address:
        return _missing_param("Provide an address, or set all=True to sweep the whole program")

    port = _get_instance_port(port)
    payload: dict = {}
    if all:
        payload["all"] = True
    else:
        payload["address"] = address

    response = safe_post(port, "raw-image/cleanup", payload)
    return simplify_response(response)


def _missing_param(msg: str) -> dict:
    return {"success": False, "error": {"code": "MISSING_PARAMETER", "message": msg},
            "timestamp": int(time.time() * 1000)}


# ================= The target triage =================
#
# What is this file, and what does it need? The format comes from the bytes
# and never from the name of the file.
#
# The bridge ships as one file and imports nothing from the "ghydra"
# package, so the identification is written out here. The CLI carries the
# deeper version - the resources of a PE, the sections of an ELF, the
# entries of an APK - and this one answers the question the agent asks
# first: which tool is this for.

TRIAGE_MAX_LIST = 200


def _triage_read(path: str, length: int = 4096) -> bytes:
    """The first bytes of a file, or nothing."""
    try:
        with open(path, "rb") as handle:
            return handle.read(length)
    except OSError:
        return b""


def _triage_entropy(data: bytes) -> float:
    """The Shannon entropy of the bytes, in bits per byte."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = float(len(data))
    entropy = 0.0
    for count in counts:
        if count:
            share = count / total
            entropy -= share * math.log(share, 2)
    return entropy


def _triage_u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "little") if len(data) >= offset + 2 else 0


def _triage_u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little") if len(data) >= offset + 4 else 0


def _triage_u64(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 8], "little") if len(data) >= offset + 8 else 0


def _triage_is_text(data: bytes) -> bool:
    """Whether the bytes look like text."""
    if not data:
        return False
    printable = sum(1 for byte in data if 32 <= byte < 127 or byte in (9, 10, 13))
    return printable / len(data) > 0.85


def _triage_identify(path: str) -> dict:
    """What the file is, from its bytes."""
    data = _triage_read(path)
    facts: dict = {}
    fmt = "unknown"

    if data[:2] == b"MZ":
        fmt = "pe"
        lfanew = _triage_u32(data, 0x3c)
        facts["machine"] = _triage_u16(data, lfanew + 4)
        facts["section_count"] = _triage_u16(data, lfanew + 6)
        facts["timestamp"] = _triage_u32(data, lfanew + 8)
        optional = lfanew + 24
        magic = _triage_u16(data, optional)
        facts["is_64bit"] = magic == 0x20b
        facts["subsystem"] = _triage_u16(data, optional + 68)
        facts["image_base"] = hex(_triage_u64(data, optional + 24) if magic == 0x20b
                                  else _triage_u32(data, optional + 28))
        facts["entry_point"] = hex(_triage_u32(data, optional + 16))
        characteristics = _triage_u16(data, lfanew + 22)
        facts["is_dll"] = bool(characteristics & 0x2000)
        # The COM descriptor is the fifteenth data directory: a managed
        # assembly has one, and a native one does not.
        directories = optional + (112 if magic == 0x20b else 96)
        facts["is_dotnet"] = _triage_u32(data, directories + 14 * 8) != 0
    elif data[:4] == b"\x7fELF":
        fmt = "elf"
        is_64 = data[4] == 2
        little = data[5] == 1
        order = "little" if little else "big"
        facts["class"] = 64 if is_64 else 32
        facts["endianness"] = order
        facts["type"] = int.from_bytes(data[16:18], order)
        facts["machine"] = int.from_bytes(data[18:20], order)
        facts["is_core"] = facts["type"] == 4
        if facts["is_core"]:
            fmt = "core"
        facts["entry_point"] = hex(int.from_bytes(data[24:32] if is_64 else data[24:28], order))
    elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                      b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        fmt = "mach-o"
        facts["bits"] = 64 if data[4] in (0xCF, 0xCF) or data[:4] in (b"\xfe\xed\xfa\xcf",
                                                                     b"\xcf\xfa\xed\xfe") else 32
        facts["cputype"] = int.from_bytes(data[4:8], "little")
        facts["filetype"] = int.from_bytes(data[12:16], "little")
    elif data[:4] == b"dex\n":
        fmt = "dex"
        facts["version"] = data[4:7].decode("ascii", "replace")
        facts["class_count"] = _triage_u32(data, 96)
    elif data[:4] == b"\x00asm":
        fmt = "wasm"
        facts["version"] = int.from_bytes(data[4:8], "little")
    elif data[:4] == b"CAFE":
        fmt = "class"
        facts["version"] = f"{_triage_u16(data, 6)}.{_triage_u16(data, 4)}"
    elif data[:4] == b"MDMP":
        fmt = "core"
        facts["kind"] = "windows minidump"
    elif data[:3] == b"\x60\x80\x60":
        fmt = "evm"
        facts["code_size"] = len(data)
    elif data[:2] == b"PK":
        fmt = "zip"
        try:
            import zipfile
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
            facts["entry_count"] = len(names)
            if any(name.startswith("AndroidManifest.xml") for name in names):
                fmt = "apk"
                facts["entry_count"] = len(names)
                facts["has_dex"] = any(name.endswith(".dex") for name in names)
                facts["native_libraries"] = [
                    name for name in names if name.endswith(".so")][:TRIAGE_MAX_LIST]
            elif any(name.endswith("app.asar") or "/app.asar" in name for name in names):
                facts["has_asar"] = True
        except Exception:
            facts["entry_count"] = 0
    elif data[:2] == b"\x1f\x8b":
        fmt = "gzip"
    elif data[:4] == b"%PDF":
        fmt = "pdf"
    elif data[:16] == b"SQLite format 3\x00":
        fmt = "sqlite"
    elif data[:6] in (b"bplist", b"<?xml "):
        fmt = "plist"
    elif data[:4] == b"\x27\x05\x19\x56":
        fmt = "firmware"
        facts["kind"] = "uImage"
        facts["payload_size"] = _triage_u32(data, 4)
    elif data[:4] == b"hsqs":
        fmt = "firmware"
        facts["kind"] = "squashfs"
    elif data[:4] == b"\x85\x19\x19\x98":
        fmt = "firmware"
        facts["kind"] = "jffs2"
    elif data[:4] == b"\x45\x3d\xcd\x28":
        fmt = "firmware"
        facts["kind"] = "cramfs"
    elif _triage_is_text(data):
        fmt = "text"
        stripped = data.strip()
        if stripped.startswith(b"{") and b'"log"' in stripped:
            try:
                import json
                document = json.loads(open(path, "r", encoding="utf-8",
                                          errors="replace").read())
                entries = (document.get("log") or {}).get("entries")
                if isinstance(entries, list):
                    fmt = "har"
                    facts["entry_count"] = len(entries)
            except Exception:
                pass

    # A script is a script, whatever it holds. The extension is the only
    # thing that says so here - the bytes of a JavaScript file are text,
    # and text is not a format on its own.
    if fmt in ("text", "unknown") and path.lower().endswith((".js", ".mjs", ".cjs")):
        fmt = "javascript"
        facts["kind"] = "javascript"

    return {"format": fmt, "facts": facts}


def _triage_recommendations(fmt: str, facts: dict) -> list:
    """What a target of this kind needs."""
    out = []
    if fmt == "pe":
        if facts.get("is_dotnet"):
            out.append("managed .NET assembly: a .NET decompiler will read it "
                       "better than a native one")
        else:
            out.append("native PE: run 'ghydra report build <path>'")
        if facts.get("is_64bit"):
            out.append("64-bit: the pointers are eight bytes wide")
    elif fmt == "elf":
        out.append("native ELF: run 'ghydra report build <path>'")
    elif fmt == "mach-o":
        out.append("Mach-O: run 'ghydra report build <path>'")
    elif fmt == "dex":
        out.append("Android DEX: the classes are Dalvik bytecode, not native code")
    elif fmt == "apk":
        out.append("Android package: unpack it and look at the classes.dex and "
                   "the native libraries")
    elif fmt == "wasm":
        out.append("WASM module: the exports are the entry points")
    elif fmt == "evm":
        out.append("EVM contract: the 4-byte selectors are in the dispatcher")
    elif fmt == "core":
        out.append("core dump: the registers of the crashing thread are the "
                   "beginning of the analysis")
    elif fmt == "javascript":
        out.append("JavaScript: look for the entry point and the source maps")
    elif fmt == "firmware":
        out.append("firmware image: unpack it before anything else")
    elif fmt == "har":
        out.append("HAR capture: the requests are the surface of the "
                   "application")
    return out


@mcp.tool()
@text_output
def inspect_target(path: str) -> dict:
    """Say what a file is, and what it needs.

    The format comes from the bytes and never from the name of the file: a
    PE, an ELF, a Mach-O, a DEX, an APK, a WASM module, an EVM contract, a
    firmware image, a JavaScript or Electron application, a core dump, a
    plist, a HAR capture. It needs neither Ghidra nor the network.

    Args:
        path: The file to look at

    Returns:
        dict: The format, the facts that identify it, and what it needs
    """
    target = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(target):
        return {"success": False,
                "error": {"code": "TRIAGE_NO_FILE",
                          "message": f"no such file: {path}"}}
    try:
        identified = _triage_identify(target)
    except Exception as exc:
        return {"success": False,
                "error": {"code": "TRIAGE_ERROR", "message": str(exc)}}

    size = 0
    try:
        size = os.path.getsize(target)
    except OSError:
        pass

    facts = identified.get("facts") or {}
    fmt = identified.get("format", "unknown")
    return {"success": True,
            "result": {
                "path": target,
                "format": fmt,
                "size": size,
                "facts": facts,
                "recommendations": _triage_recommendations(fmt, facts),
            }}




# ================= Headless: the API without a window =================
#
# The bridge is a standalone script: it ships as one file and imports
# nothing from the "ghydra" package. The helpers below are therefore the
# same ones the CLI has, written out again - the pattern the Kuna
# integration already follows.
#
# What is here: a headless Ghidra run that serves the same REST API from
# an analysis, with no window and nobody watching. The run outlives the
# call that started it, so an agent can analyse a binary and then use the
# ordinary tools on it.

HEADLESS_DEFAULT_PORT = 8192
HEADLESS_SCRIPT = "GhidraHeadlessServer"
HEADLESS_POLL = 0.25

# The headless analyzer's own heap default, and the two flags it uses to
# keep the GC and the JIT compiler from taking a thread per core.
HEADLESS_MAXMEM = "2G"
HEADLESS_VMARGS = ["-XX:ParallelGCThreads=2", "-XX:CICompilerCount=2"]

# Retain our children so poll() can reap them instead of treating zombies as live.
_headless_children: Dict[int, subprocess.Popen] = {}
_headless_children_lock = Lock()


def _headless_state_dir() -> str:
    """Where the state of the runs lives."""
    base = os.environ.get("GHYDRA_STATE_DIR")
    if not base:
        base = os.path.join(os.path.expanduser("~"), ".ghydra")
    try:
        os.makedirs(base, exist_ok=True)
    except OSError:
        pass
    return base


def _headless_state_path(port: int) -> str:
    return os.path.join(_headless_state_dir(), f"headless-{int(port)}.json")


def _headless_log_path(port: int) -> str:
    return os.path.join(_headless_state_dir(), f"headless-{int(port)}.log")


def _headless_stop_file(port: int) -> str:
    """The file the launcher leaves behind to stop the run."""
    directory = os.environ.get("GHYDRA_STATE_DIR") or os.path.join(os.path.expanduser("~"), ".ghidra")
    return os.path.join(directory, f"headless-{int(port)}.stop")


def _headless_candidate_homes() -> list:
    """The places Ghidra is usually installed."""
    home = os.path.expanduser("~")
    candidates = []
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA", "")
        program = os.environ.get("ProgramFiles", r"C:\Program Files")
        if local:
            candidates.append(os.path.join(local, "Programs", "Ghidra"))
        if program:
            candidates.append(os.path.join(program, "Ghidra"))
        candidates.append(os.path.join(home, "scoop", "apps", "ghidra", "current"))
        candidates.append(os.path.join(home, "ghidra"))
    else:
        candidates.extend(["/opt/ghidra", "/usr/local/ghidra", "/usr/share/ghidra",
                           os.path.join(home, "ghidra"), os.path.join(home, "opt", "ghidra")])
    return candidates


def _headless_find_ghidra(explicit: str = "") -> str:
    """Where the Ghidra installation is."""
    for candidate in (explicit, os.environ.get("GHIDRA_HOME")):
        if candidate and os.path.isdir(candidate):
            return os.path.abspath(candidate)
    for candidate in _headless_candidate_homes():
        if os.path.isdir(candidate):
            return os.path.abspath(candidate)
    raise FileNotFoundError(
        "no Ghidra installation found. Set GHIDRA_HOME, or pass ghidra_home.")


def _headless_properties(path: str) -> dict:
    """The key/value pairs of a Java properties file."""
    out = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                if key.strip():
                    out[key.strip()] = value.strip()
    except OSError:
        pass
    return out


def _headless_java_version(java_home: str):
    """The version of a JDK, read from the release file it ships."""
    try:
        with open(os.path.join(java_home, "release"), "r", encoding="utf-8",
                  errors="replace") as handle:
            text = handle.read()
    except OSError:
        return None
    match = re.search(r'JAVA_VERSION="?(\d+)', text)
    return int(match.group(1)) if match else None


def _headless_find_java(ghidra_home: str, explicit: str = "") -> str:
    """The JDK to run Ghidra with.

    Ghidra's own LaunchSupport is asked first when there is a java to ask
    it with: it answers with a JDK the installation supports, which is
    better than any search.
    """
    properties = _headless_properties(
        os.path.join(ghidra_home, "Ghidra", "application.properties"))
    required = properties.get("application.java.min", "")
    try:
        required = int(required) if required else 0
    except ValueError:
        required = 0

    candidates = []
    if explicit:
        candidates.append(explicit)
    env_home = os.environ.get("JAVA_HOME", "")
    if env_home:
        candidates.append(env_home)

    support = os.path.join(ghidra_home, "support", "LaunchSupport.jar")
    probe = os.path.join(env_home, "bin", "java.exe" if os.name == "nt" else "java")
    if not os.path.isfile(probe):
        probe = shutil.which("java") or ""
    if probe and os.path.isfile(support):
        try:
            output = subprocess.run(
                [probe, "-cp", support, "LaunchSupport", ghidra_home, "-jdk_home", "-save"],
                capture_output=True, text=True, timeout=120).stdout or ""
            for line in output.splitlines():
                candidate = line.strip()
                if candidate and os.path.isdir(candidate):
                    candidates.append(candidate)
        except (OSError, subprocess.SubprocessError):
            pass

    for candidate in candidates:
        version = _headless_java_version(candidate)
        if version is None:
            continue
        if required and version < required:
            continue
        return os.path.abspath(candidate)

    raise FileNotFoundError(
        f"no JDK {required or ''} or newer was found. Set JAVA_HOME, or pass "
        "java_home.")


def _headless_vmargs(ghidra_home: str, java_home: str) -> list:
    """The VM arguments of the installation, as Ghidra itself reads them."""
    support = os.path.join(ghidra_home, "support", "LaunchSupport.jar")
    java = os.path.join(java_home, "bin", "java.exe" if os.name == "nt" else "java")
    if not os.path.isfile(support) or not os.path.isfile(java):
        return []
    try:
        output = subprocess.run(
            [java, "-cp", support, "LaunchSupport", ghidra_home, "-vmargs"],
            capture_output=True, text=True, timeout=120).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip() for line in output.splitlines() if line.strip()]


def _headless_project_index(project_dir: str, project_name: str) -> str:
    """The index of the files in a project.

    Ghidra keeps it as plain text: one line per file, with the name of the
    file and the id of its content. It is what says whether a program is
    already in the project.
    """
    path = os.path.join(project_dir, f"{project_name}.rep", "idata", "~index.dat")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def _headless_program_in_project(project_dir: str, project_name: str, program: str) -> bool:
    """Whether the program is already in the project.

    Importing a program that is already there fails, and the run ends
    without ever reaching the script that starts the server. When the
    program is there, the run has to process it instead of importing it.
    """
    index = _headless_project_index(project_dir, project_name)
    if not index:
        return False
    return f":{os.path.basename(program)}:" in index


def _headless_command(ghidra_home: str, java_home: str, project_dir: str,
                      project_name: str, binary: str, port: int,
                      process: bool = False, overwrite: bool = False,
                      raw: bool = False, language_id: str | None = None,
                      image_base: str | None = None,
                      compiler_spec: str | None = None) -> list:
    """The command that starts a headless run.

    It is the JVM invocation the launcher makes, not the launcher itself:
    the Windows launcher asks "press any key to continue" when it fails,
    because it cannot tell a double-click from a shell - and a launcher
    that was started by another program is exactly that case.
    """
    options = _core_normalize_raw_import(raw, language_id, image_base, compiler_spec)
    utility = os.path.join(ghidra_home, "Ghidra", "Framework", "Utility", "lib", "Utility.jar")
    if not os.path.isfile(utility):
        raise FileNotFoundError(f"no Utility.jar in {utility}")
    java = os.path.join(java_home, "bin", "java.exe" if os.name == "nt" else "java")
    command = [java]
    command += _headless_vmargs(ghidra_home, java_home)
    command.append(f"-Xmx{HEADLESS_MAXMEM}")
    command += HEADLESS_VMARGS
    for name in ("GHIDRA_JAVA_OPTIONS", "GHIDRA_HEADLESS_JAVA_OPTIONS"):
        value = os.environ.get(name, "")
        if value.strip():
            command += [part for part in re.split(r"\s+", value.strip()) if part]
    command.append(f"-Duser.home={os.path.expanduser('~')}")
    command += ["-cp", utility, "ghidra.Ghidra", "ghidra.app.util.headless.AnalyzeHeadless"]
    command += [project_dir, project_name]
    if process:
        command += ["-process", os.path.basename(binary)]
    else:
        command += ["-import", binary]
        if overwrite:
            command.append("-overwrite")
        command += _core_raw_import_arguments(options)
    command += ["-postScript", HEADLESS_SCRIPT, f"port={int(port)}"]
    return command


def _headless_project_dir() -> str:
    """Where the projects live.

    Ghidra refuses a project path with an element that starts with a dot,
    and ".ghidra" is exactly that - so the projects live in Ghidra's own
    convention, in the home directory.
    """
    return os.path.join(os.path.expanduser("~"), "ghidra_projects")


def _headless_api_answers(host: str, port: int, timeout: float = 5.0) -> bool:
    """Whether the API answers on the port.

    The probe carries the bearer token: a worker that enforces one answers
    401 without it, and that looks exactly like a worker that is not there.
    """
    try:
        response = requests.get(f"http://{host}:{int(port)}/", timeout=timeout,
                                headers=_auth_headers())
    except Exception:
        return False
    return response.status_code == 200


def _headless_process_alive(pid: int) -> bool:
    """Whether the process of a run is still there."""
    if not pid:
        return False
    with _headless_children_lock:
        child = _headless_children.get(int(pid))
        if child is not None:
            alive = child.poll() is None
            if not alive:
                _headless_children.pop(int(pid), None)
            return alive
    if os.name == "nt":
        try:
            output = subprocess.run(["tasklist", "/FI", f"PID eq {int(pid)}", "/NH"],
                                    capture_output=True, text=True, timeout=10).stdout or ""
        except (OSError, subprocess.SubprocessError):
            return False
        return str(pid) in output
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _headless_process_is_ours(pid: int, port: int | None = None) -> bool:
    """Whether the process is the headless run this bridge started.

    A PID on its own says nothing - the operating system reuses them, and
    a run that died leaves its state behind. The command line is read, and
    the process is only ours when it carries the marker of the headless
    script.
    """
    if not pid:
        return False
    try:
        if os.name == "nt":
            command = ("Get-CimInstance Win32_Process -Filter "
                       f"'ProcessId={int(pid)}' | Select-Object -ExpandProperty CommandLine")
            output = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True, text=True, timeout=30).stdout or ""
        else:
            output = subprocess.run(["ps", "-p", str(int(pid)), "-o", "command="],
                                    capture_output=True, text=True, timeout=30).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return False
    return (HEADLESS_SCRIPT.lower() in (output or "").lower()
            and (port is None or re.search(rf"port={int(port)}(?!\d)", output) is not None))


def _headless_load_state(port: int) -> dict:
    """The run remembered for a port."""
    try:
        with open(_headless_state_path(port), "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _headless_save_state(port: int, state: dict) -> None:
    """Remember a run."""
    try:
        with open(_headless_state_path(port), "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2)
    except OSError:
        pass


def _headless_clear_state(port: int) -> None:
    """Forget a run."""
    try:
        os.remove(_headless_state_path(port))
    except OSError:
        pass


def _headless_slug(binary: str) -> str:
    """A project name for a binary."""
    stem = os.path.splitext(os.path.basename(binary))[0]
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", stem).strip("_") or "binary"


def _headless_raw_project_name(binary: str, options: dict) -> str:
    """Use the CLI's path and mapping identity for a raw project."""
    absolute = os.path.realpath(os.path.abspath(os.path.expanduser(binary)))
    path_digest = hashlib.sha256(os.path.normcase(absolute).encode("utf-8")).hexdigest()[:8]
    mapping = json.dumps(options, sort_keys=True, separators=(",", ":"))
    mapping_digest = hashlib.sha256(mapping.encode("utf-8")).hexdigest()[:12]
    return f"{_headless_slug(absolute)}-{path_digest}-raw-{mapping_digest}"


def _headless_binary_provenance(binary: str, options: dict) -> dict:
    binary = os.path.realpath(binary) if options else os.path.abspath(binary)
    info = os.stat(binary)
    return {"binary": os.path.abspath(binary), "size": int(info.st_size),
            "mtime": int(info.st_mtime), "mtime_ns": int(info.st_mtime_ns), **options}


def _headless_import_plan(project_dir: str, project_name: str,
                          binary: str, options: dict, *, require_claim: bool = False) -> tuple:
    """Never process or overwrite a project with a different raw mapping."""
    present = _headless_program_in_project(project_dir, project_name, binary)
    sidecar = os.path.join(project_dir, f"{project_name}.ghydra.json")
    try:
        with open(sidecar, "r", encoding="utf-8") as handle:
            recorded = json.load(handle)
    except (OSError, ValueError):
        recorded = None
    existing = present or any(os.path.exists(os.path.join(project_dir, project_name + suffix))
                              for suffix in (".gpr", ".rep"))
    raw_keys = ("raw", "language_id", "image_base", "compiler_spec")
    recorded_raw = isinstance(recorded, dict) and any(key in recorded for key in raw_keys)
    if (options and (require_claim or existing or os.path.exists(sidecar))) or recorded_raw:
        if not isinstance(recorded, dict):
            raise ValueError("existing raw project has no trustworthy import provenance")
        try:
            previous = _core_normalize_raw_import(
                recorded.get("raw", False), recorded.get("language_id"),
                recorded.get("image_base"), recorded.get("compiler_spec"))
        except ValueError as exc:
            raise ValueError("existing project has invalid raw import provenance") from exc
        if previous != options or (options and recorded.get("binary") != os.path.realpath(binary)):
            raise ValueError("existing project uses a different raw import mapping or source")
    if not options:
        return present, False
    current = _headless_binary_provenance(binary, options)
    unchanged = (isinstance(recorded, dict)
                 and all(recorded.get(key) == current[key]
                         for key in ("binary", "size", "mtime_ns")))
    return present and unchanged, present and not unchanged


def _headless_write_raw_provenance(project_dir: str, project_name: str,
                                   source_identity: dict, *, exclusive: bool = False) -> None:
    sidecar = os.path.join(project_dir, f"{project_name}.ghydra.json")
    with open(sidecar, "x" if exclusive else "w", encoding="utf-8") as handle:
        json.dump(source_identity, handle, indent=2)


def _headless_claim_raw_import_mapping(project_dir: str, project_name: str,
                                       binary: str, options: dict) -> None:
    """Claim a fresh project or verify the existing claim before choosing import mode."""
    _headless_import_plan(project_dir, project_name, binary, options)
    try:
        _headless_write_raw_provenance(
            project_dir, project_name, {"binary": binary, **options}, exclusive=True)
    except FileExistsError:
        pass
    _headless_import_plan(project_dir, project_name, binary, options, require_claim=True)


def _headless_abort_raw_start(process, port: int) -> str:
    """Clean up only the child this failed startup created."""
    try:
        process.terminate()
        process.wait(timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"; stopping the started worker failed: {exc}"
    with _headless_children_lock:
        _headless_children.pop(process.pid, None)
    _headless_clear_state(port)
    return ""


@mcp.tool()
@text_output
def headless_start(binary: str, port: int = HEADLESS_DEFAULT_PORT,
                   timeout: int = 900, ghidra_home: str = "",
                   java_home: str = "", async_mode: bool = False,
                   raw: StrictBool = False, language_id: str | None = None,
                   image_base: str | None = None,
                   compiler_spec: str | None = None) -> dict:
    """Analyse a binary and serve the API from it, with no window.

    The run imports the binary, analyses it, and then answers the ordinary
    GhidraMCP tools on that analysis - with no CodeBrowser and nobody
    watching. It outlives this call: the tools keep working until
    "headless_stop" is called.

    The analysis of a big binary takes minutes, so the call waits for the
    API to come up (the "timeout" is how long it waits). With async_mode=True
    it does not wait at all: a task handle comes back immediately, the wait
    runs in the background, and tasks_get(task_id) says when the API is up.
    The run itself is not affected by cancelling the task - it is meant to
    outlive this call; use headless_stop for that.

    Args:
        binary: The file to analyse
        port: The port to serve on (default: 8192)
        timeout: Seconds to wait for the API (default: 900)
        ghidra_home: Path of the Ghidra installation (default: GHIDRA_HOME)
        java_home: Path of the JDK (default: the one Ghidra supports)
        async_mode: Return a task handle immediately; the wait for the API
                    runs in the background (poll tasks_get).
        raw: Force BinaryLoader import, even for recognized executable formats.
        language_id: Full native Ghidra language ID; required with raw.
        image_base: Unsigned image address, decimal or 0x hex; required with raw.
        compiler_spec: Native compiler spec ID; omitted uses the language default.

    Returns:
        dict: The port, the url, the pid, the project and the log
    """
    try:
        options = _core_normalize_raw_import(raw, language_id, image_base, compiler_spec)
    except ValueError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_INVALID_ARGUMENT", "message": str(exc)}}
    run = lambda: _headless_start_raw(binary, port, timeout, ghidra_home, java_home,
                                      **options)
    if async_mode:
        return _task_spawn(
            "headless_start",
            f"{os.path.basename(binary)} on port {port}",
            body=run,
            result_of=lambda outcome: outcome)
    return run()


def _headless_start_raw(binary: str, port: int = HEADLESS_DEFAULT_PORT,
                        timeout: int = 900, ghidra_home: str = "",
                        java_home: str = "", raw: bool = False,
                        language_id: str | None = None,
                        image_base: str | None = None,
                        compiler_spec: str | None = None) -> dict:
    """The run itself, without the tool around it.

    The session tools need the same thing the headless tools do, so the
    work is here and the tool is the wrapper around it.
    """
    try:
        options = _core_normalize_raw_import(raw, language_id, image_base, compiler_spec)
    except ValueError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_INVALID_ARGUMENT", "message": str(exc)}}
    path = os.path.abspath(os.path.expanduser(binary))
    if options:
        path = os.path.realpath(path)
    if not os.path.isfile(path):
        return {"success": False,
                "error": {"code": "HEADLESS_NO_FILE",
                          "message": f"no such binary: {path}"}}

    try:
        home = _headless_find_ghidra(ghidra_home)
    except FileNotFoundError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_NO_GHIDRA", "message": str(exc)}}

    try:
        java = _headless_find_java(home, java_home)
    except FileNotFoundError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_NO_JDK", "message": str(exc)}}

    if _headless_api_answers(ghidra_host, port):
        return {"success": False,
                "error": {"code": "HEADLESS_PORT_IN_USE",
                          "message": f"something is already serving the API on "
                                     f"{ghidra_host}:{port}"}}

    project_dir = _headless_project_dir()
    project_name = (_headless_raw_project_name(path, options) if options
                    else _headless_slug(path))
    try:
        os.makedirs(project_dir, exist_ok=True)
    except OSError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_BAD_PROJECT_DIR", "message": str(exc)}}

    try:
        source_identity = _headless_binary_provenance(path, options) if options else {}
        if options:
            try:
                _headless_claim_raw_import_mapping(project_dir, project_name, path, options)
            except OSError as exc:
                return {"success": False,
                        "error": {"code": "HEADLESS_PROVENANCE", "message": str(exc)}}
        process_existing, overwrite = _headless_import_plan(
            project_dir, project_name, path, options, require_claim=bool(options))
        command_options = dict(options)
        if overwrite:
            command_options["overwrite"] = True
        command = _headless_command(
            home, java, project_dir, project_name, path, port,
            process=process_existing, **command_options)
    except FileNotFoundError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_LAUNCH", "message": str(exc)}}
    except ValueError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_RAW_PROJECT_MISMATCH", "message": str(exc)}}
    except OSError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_LAUNCH", "message": str(exc)}}


    log = _headless_log_path(port)
    try:
        handle = open(log, "a", encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_LAUNCH", "message": str(exc)}}

    kwargs = {"stdout": handle, "stderr": subprocess.STDOUT,
              "stdin": subprocess.DEVNULL, "cwd": project_dir}
    if os.name == "nt":
        kwargs["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP
                                   | getattr(subprocess, "DETACHED_PROCESS", 0))
    else:
        kwargs["start_new_session"] = True

    try:
        if options:
            _headless_import_plan(project_dir, project_name, path, options, require_claim=True)
        process = subprocess.Popen(command, **kwargs)
    except ValueError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_RAW_PROJECT_MISMATCH", "message": str(exc)}}
    except OSError as exc:
        handle.close()
        return {"success": False,
                "error": {"code": "HEADLESS_LAUNCH", "message": str(exc)}}
    finally:
        handle.close()
    with _headless_children_lock:
        _headless_children[process.pid] = process

    _headless_save_state(port, {
        "port": int(port), "pid": process.pid, "binary": path,
        "project_dir": project_dir, "project_name": project_name,
        "ghidra_home": home, "java_home": java, "log": log,
        "started_at": time.time(), **options,
    })

    deadline = time.time() + max(1, int(timeout))
    while time.time() < deadline:
        if not _headless_process_alive(process.pid):
            return {"success": False,
                    "error": {"code": "HEADLESS_DIED",
                              "message": f"the headless run ended before the API came "
                                         f"up. See {log}"}}
        if _headless_api_answers(ghidra_host, port):
            if options:
                try:
                    current_identity = _headless_binary_provenance(path, options)
                except OSError:
                    current_identity = {}
                if current_identity != source_identity:
                    message = "the binary changed during raw import; no import provenance was trusted"
                    try:
                        _headless_write_raw_provenance(
                            project_dir, project_name, {"binary": path, **options})
                    except OSError as exc:
                        message += f"; invalidating stale provenance failed: {exc}"
                    message += _headless_abort_raw_start(process, port)
                    return {"success": False,
                            "error": {"code": "HEADLESS_BINARY_CHANGED", "message": message}}
                try:
                    _headless_write_raw_provenance(project_dir, project_name, source_identity)
                except OSError as exc:
                    message = str(exc) + _headless_abort_raw_start(process, port)
                    return {"success": False,
                            "error": {"code": "HEADLESS_PROVENANCE", "message": message}}
            register_instance(int(port), f"http://{ghidra_host}:{int(port)}")
            return {"success": True,
                    "result": {
                        "message": f"The API is serving on http://{ghidra_host}:{int(port)}",
                        "port": int(port), "pid": process.pid, "binary": path,
                        "project": f"{project_dir}/{project_name}", "log": log,
                        "project_dir": project_dir, "project_name": project_name, **options}}
        time.sleep(HEADLESS_POLL)

    return {"success": False,
            "error": {"code": "HEADLESS_TIMEOUT",
                      "message": f"the API did not answer within {timeout}s. See {log}"}}


@mcp.tool()
@text_output
def headless_stop(port: int = HEADLESS_DEFAULT_PORT, timeout: int = 20) -> dict:
    """Stop a headless run, saving the analysis on its way out.

    The stop is polite: the run is asked to end, so that Ghidra saves the
    program and closes the project, and the project is left unlocked. The
    analysis stays in the project and the program can be opened in Ghidra
    later.

    Args:
        port: The port of the run (default: 8192)
        timeout: Seconds to wait for the run to end (default: 20)

    Returns:
        dict: Whether the run was stopped and whether it was saved
    """
    return _headless_stop_raw(port, timeout)


def _headless_repository_request(state: dict, method: str, path: str, **kwargs) -> dict | None:
    """Confirm a scoped worker response without exposing native errors or reading credentials."""
    host = state.get("host") or ghidra_host
    try:
        response = _http_session().request(
            method, f"http://{host}:{int(state['port'])}{path}", timeout=30, **kwargs)
        payload = response.json()
    except Exception:
        return None
    if (not response.ok or not isinstance(payload, dict)
            or payload.get("success") is not True):
        return None
    result = payload.get("result")
    return result if isinstance(result, dict) else None


def _headless_repository_entry(state: dict) -> dict | None:
    """Read fresh saved-change metadata for exactly the originally approved program."""
    path = "/" + state["program"]
    folder = path.rpartition("/")[0] or "/"
    offset = 0
    while True:
        page = _headless_repository_request(
            state, "GET", "/repositories/files",
            params={"profile": state["repository_profile"], "path": folder,
                    "offset": offset, "limit": 1000})
        entries = page.get("entries") if page is not None else None
        if not isinstance(entries, list):
            return None
        entry = next((row for row in entries if isinstance(row, dict)
                      and row.get("path") == path and row.get("type") == "file"), None)
        if entry is not None:
            return entry
        if not page.get("has_more") or not entries:
            return None
        offset += len(entries)


def _headless_save_repository(port: int, state: dict) -> bool:
    """Save the independent workspace, never the analyzer's bootstrap program."""
    state["repository_saved"] = None
    result = _headless_repository_request(
        state, "POST", "/program/save", params={"workspace_only": "true"})
    value = result.get("saved") if result is not None else None
    state["repository_saved"] = value if type(value) is bool else None
    if value is True:
        state["checked_in"] = None
    _headless_save_state(port, state)
    return (value is True or (value is False and result.get("detail") == "no unsaved changes"))


def _headless_checkin_repository(port: int, state: dict) -> bool:
    """Publish saved changes, with fresh metadata even after a timed-out stop."""
    previously_confirmed = state.get("checked_in") is True
    state["checked_in"] = None
    _headless_save_state(port, state)
    entry = _headless_repository_entry(state)
    modified = entry.get("modified_since_checkout") if entry is not None else None
    if modified is False:
        state["checked_in"] = previously_confirmed
        _headless_save_state(port, state)
        return True
    if modified is not True:
        return False
    result = _headless_repository_request(
        state, "POST", "/repositories/checkin",
        json={"profile": state["repository_profile"], "path": "/" + state["program"],
              "comment": state["commit"], "keep_checked_out": True})
    value = result.get("checked_in") if result is not None else None
    state["checked_in"] = value if type(value) is bool else None
    _headless_save_state(port, state)
    return value is True


def _headless_stop_raw(port: int = HEADLESS_DEFAULT_PORT, timeout: int = 20,
                       *, session: dict | None = None) -> dict:
    """Save/check in before a polite stop; retain the worker on any refusal."""
    state = _headless_load_state(port)
    if session is not None and session.get("repository_profile"):
        if (not state or state.get("pid") != session.get("pid")
                or any(state.get(key) != session.get(key)
                       for key in ("repository_profile", "program", "writable", "commit"))):
            return {"success": False,
                    "error": {"code": "SESSION_NOT_RUNNING",
                              "message": "The repository worker state is unavailable."}}
    if not state:
        return {"success": False,
                "error": {"code": "HEADLESS_NO_RUN",
                          "message": f"no headless run is known on port {port}"}}

    repository = bool(state.get("repository_profile"))
    pid = int(state.get("pid") or 0)
    if not pid or not _headless_process_is_ours(pid, port=port):
        if repository:
            # A failed ownership lookup is not proof that the worker is gone.
            # Keep its checkout and session addressable until ownership is known.
            return {"success": False,
                    "error": {"code": "HEADLESS_STOP_REFUSED",
                              "message": "Repository worker ownership could not be confirmed; its process and state were retained."}}
        # The state outlived the run, and the PID may belong to something
        # else by now. Nothing is killed.
        _headless_clear_state(port)
        return {"success": True,
                "result": {"message": f"the run on port {port} was not there "
                                      f"anymore; the stale state was cleared",
                           "port": int(port), "saved": False, "stopped": False}}

    if repository:
        program = state.get("program")
        commit = state.get("commit")
        # The CLI persists a canonical literal path and an explicit write approval.
        # Never fall back to a local stop when repository state is incomplete.
        if (not isinstance(program, str) or not program
                or any(not part or part in (".", "..") or part.startswith("-")
                       for part in program.split("/"))
                or any(c in program for c in "\\*?%:#")
                or any(ord(c) < 32 or ord(c) == 127 for c in program)
                or type(state.get("writable")) is not bool
                or state["writable"] != (commit is not None)
                or (commit is not None and
                    (not isinstance(commit, str) or not commit.strip() or len(commit) > 4096
                     or any(ord(c) < 32 for c in commit)))):
            return {"success": False,
                    "error": {"code": "HEADLESS_STOP_REFUSED",
                              "message": "The repository close approval is unavailable; the worker remains available."}}
        state["port"] = int(port)
        if not _headless_save_repository(port, state):
            return {"success": False,
                    "error": {"code": "HEADLESS_STOP_REFUSED",
                              "message": "The active repository workspace could not be saved; the worker remains available."}}
        if state["writable"] and not _headless_checkin_repository(port, state):
            return {"success": False,
                    "error": {"code": "HEADLESS_STOP_REFUSED",
                              "message": "Repository check-in was not confirmed; the worker remains available."}}
        saved = state["repository_saved"] is True
    else:
        try:
            response = requests.post(
                f"http://{state.get('host') or ghidra_host}:{int(port)}/program/save",
                timeout=30, headers=_auth_headers())
            saved = response.ok
        except Exception:
            saved = False

    flag = _headless_stop_file(port)
    try:
        os.makedirs(os.path.dirname(flag), exist_ok=True)
        with open(flag, "w", encoding="utf-8") as handle:
            handle.write(str(time.time()))
    except OSError:
        flag = ""

    stopped = False
    if flag:
        deadline = time.time() + max(1, int(timeout))
        while time.time() < deadline:
            if not _headless_process_alive(pid):
                stopped = True
                break
            time.sleep(HEADLESS_POLL)

    if not stopped:
        # Cancelling the request lets the still-live worker continue serving.
        # Normal shutdown must never turn a timeout/refusal into a forced kill.
        try:
            os.remove(_headless_stop_file(port))
        except OSError:
            pass
        return {"success": False,
                "error": {"code": "HEADLESS_STOP_REFUSED",
                          "message": "The worker has not finished stopping; its process and state were retained."}}

    try:
        os.remove(_headless_stop_file(port))
    except OSError:
        pass
    _headless_clear_state(port)
    with instances_lock:
        active_instances.pop(int(port), None)
    result = {"message": f"the run on port {port} was stopped",
              "port": int(port), "saved": saved, "stopped": True}
    if repository:
        result.update(saved=state.get("repository_saved"), checked_in=state.get("checked_in"),
                      confirmation_unknown=(state.get("repository_saved") is None
                                            or state.get("checked_in") is None))
    return {"success": True, "result": result}


@mcp.tool()
@text_output
def headless_status(port: int = HEADLESS_DEFAULT_PORT) -> dict:
    """What is known about the headless run on a port.

    Args:
        port: The port to look at (default: 8192)

    Returns:
        dict: Whether the run is alive, what it analyses and where its log is
    """
    state = _headless_load_state(port)
    if not state:
        return {"success": True,
                "result": {"port": int(port), "known": False, "running": False,
                           "api": _headless_api_answers(ghidra_host, port)}}
    pid = int(state.get("pid") or 0)
    return {"success": True,
            "result": {"port": int(port), "known": True,
                       "running": _headless_process_alive(pid),
                       "api": _headless_api_answers(ghidra_host, port),
                       "pid": pid, "binary": state.get("binary", ""),
                       "project_dir": state.get("project_dir", ""),
                       "project_name": state.get("project_name", ""),
                       "log": state.get("log", ""),
                       "started_at": state.get("started_at", 0)}}


# ================= The doctor =================

@mcp.tool()
@text_output
def doctor_check() -> dict:
    """Check that everything is in place, and say what is not.

    The Ghidra installation, the JDK it needs, the extension, the port,
    the project directory, the API, Kuna and the x64dbg plugin. Every
    problem comes with the command that solves it.

    Returns:
        dict: One entry per check, with its status and its hint
    """
    checks = []

    def add(name: str, status: str, detail: str, hint: str = "") -> None:
        checks.append({"name": name, "status": status, "detail": detail, "hint": hint})

    home = ""
    try:
        home = _headless_find_ghidra()
        properties = _headless_properties(
            os.path.join(home, "Ghidra", "application.properties"))
        version = properties.get("application.version", "")
        add("ghidra", "ok", f"{home}" + (f" (version {version})" if version else ""))
    except FileNotFoundError as exc:
        add("ghidra", "fail", str(exc),
            'Set GHIDRA_HOME, or put "ghidra_home" in ~/.ghydra/config.json.')

    if home:
        try:
            java = _headless_find_java(home)
            version = _headless_java_version(java)
            add("jdk", "ok", f"{java}" + (f" (JDK {version})" if version else ""))
        except FileNotFoundError as exc:
            add("jdk", "fail", str(exc),
                'Install a JDK and point at it: "java_home" in ~/.ghydra/config.json.')

        settings = os.path.join(os.environ.get("APPDATA", ""), "ghidra") if os.name == "nt" \
            else os.path.join(os.path.expanduser("~"), ".config", "ghidra")
        installed = False
        for root, directories, files in os.walk(settings):
            if "extension.properties" in files and "Ghydra" in root:
                installed = True
                break
            if len(root.split(os.sep)) > len(settings.split(os.sep)) + 3:
                directories[:] = []
        add("extension", "ok" if installed else "fail",
            "installed" if installed else f"not installed under {settings}",
            "" if installed else "Install the extension in the directory Ghidra loads from.")
    else:
        add("jdk", "warn", "not checked - there is no Ghidra installation")
        add("extension", "warn", "not checked - there is no Ghidra installation")

    api = _headless_api_answers(ghidra_host, DEFAULT_GHIDRA_PORT)
    add("api", "ok" if api else "warn",
        f"an instance is serving on {ghidra_host}:{DEFAULT_GHIDRA_PORT}" if api
        else f"nothing is serving on {ghidra_host}:{DEFAULT_GHIDRA_PORT}",
        "" if api else "A headless run starts one when it is needed.")

    failures = [check for check in checks if check["status"] == "fail"]
    return {"success": not failures,
            "result": {"ok": not failures, "checks": checks,
                       "failures": len(failures),
                       "warnings": len([c for c in checks if c["status"] == "warn"])}}


# ================= The evidence ledger =================
#
# Every finding gets an ID, and the ledger can be exported as a bundle.
# It is what keeps the result of an analysis from dying with the session
# it was made in.

EVIDENCE_KINDS = ("function", "string", "xref", "data", "note", "vulnerability", "custom")
EVIDENCE_ID_PREFIX = "EV-"
EVIDENCE_ID_WIDTH = 4


def _evidence_dir() -> str:
    """Where the ledgers live."""
    base = os.path.join(_headless_state_dir(), "evidence")
    try:
        os.makedirs(base, exist_ok=True)
    except OSError:
        pass
    return base


def _evidence_path(name: str) -> str:
    """The file of a ledger."""
    clean = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(name or "default")).strip("_") or "default"
    return os.path.join(_evidence_dir(), f"{clean}.json")


def _evidence_normalize_address(address: str) -> str:
    """The address in one shape: a lowercase hex with the 0x in front."""
    text = str(address or "").strip()
    if not text:
        return ""
    try:
        return hex(int(text, 16))
    except ValueError:
        return text


def _evidence_load(name: str) -> dict:
    """The ledger, as it is on disk."""
    try:
        with open(_evidence_path(name), "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _evidence_save(name: str, data: dict) -> None:
    """Write the ledger."""
    try:
        with open(_evidence_path(name), "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
    except OSError:
        pass


def _evidence_next_id(data: dict) -> str:
    """The next ID. An ID is never given out twice."""
    highest = 0
    for finding in data.get("findings") or []:
        text = str(finding.get("id") or "")
        if text.startswith(EVIDENCE_ID_PREFIX):
            try:
                highest = max(highest, int(text[len(EVIDENCE_ID_PREFIX):]))
            except ValueError:
                continue
    try:
        highest = max(highest, int(data.get("next_id") or 0))
    except (TypeError, ValueError):
        pass
    return f"{EVIDENCE_ID_PREFIX}{highest + 1:0{EVIDENCE_ID_WIDTH}d}"


@mcp.tool()
@text_output
def evidence_add(kind: str, address: str = "", name: str = "", note: str = "",
                  tags: str = "", source: str = "", code: str = "",
                  confidence: str = "medium", ledger: str = "default") -> dict:
    """Record a finding, and give it an ID.

    A finding is something that was learned about the binary: a function
    that matters, a string that is a key, an xref that explains a call. It
    gets an ID that never changes, so it can be referred to later - in a
    report, in a note, in a conversation.

    Args:
        kind: What the finding is: function, string, xref, data, note,
            vulnerability or custom
        address: Where it is, as the static address (0x140001000)
        name: The name of the thing
        note: What was learned about it
        tags: Tags, separated by commas
        source: Where it was seen - a tool, an instance, a report
        code: A snippet of code, when there is one
        confidence: high, medium or low (default: medium)
        ledger: The ledger to write into (default: "default")

    Returns:
        dict: The finding, with the ID it was given
    """
    if kind not in EVIDENCE_KINDS:
        return {"success": False,
                "error": {"code": "EVIDENCE_BAD_KIND",
                          "message": f"'{kind}' is not a kind. Use one of: "
                                     + ", ".join(EVIDENCE_KINDS)}}
    if confidence not in ("high", "medium", "low"):
        confidence = "medium"

    data = _evidence_load(ledger)
    data.setdefault("name", ledger)
    data.setdefault("created_at", time.time())
    findings = data.get("findings")
    if not isinstance(findings, list):
        findings = []
    finding_id = _evidence_next_id(data)
    tag_list = [tag.strip() for tag in str(tags or "").split(",") if tag.strip()]
    finding = {
        "id": finding_id,
        "kind": kind,
        "address": _evidence_normalize_address(address),
        "name": str(name or ""),
        "note": str(note or ""),
        "tags": tag_list,
        "source": str(source or ""),
        "code": str(code or ""),
        "confidence": confidence,
        "created_at": time.time(),
    }
    findings.append(finding)
    data["findings"] = findings
    data["updated_at"] = time.time()
    data["next_id"] = int(finding_id[len(EVIDENCE_ID_PREFIX):]) + 1
    _evidence_save(ledger, data)

    return {"success": True, "result": {"message": f"{finding_id} was recorded",
                                        "finding": finding,
                                        "ledger": _evidence_path(ledger)}}


@mcp.tool()
@text_output
def evidence_list(ledger: str = "default", kind: str = "", tag: str = "",
                  address: str = "", query: str = "") -> dict:
    """The findings of a ledger.

    Args:
        ledger: The ledger to read (default: "default")
        kind: Only the findings of this kind
        tag: Only the findings with this tag
        address: Only the findings at this address
        query: Only the findings whose name, note or address holds this text

    Returns:
        dict: The findings that matched
    """
    data = _evidence_load(ledger)
    findings = data.get("findings") or []
    wanted_address = _evidence_normalize_address(address)
    lowered = str(query or "").lower()

    out = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if kind and finding.get("kind") != kind:
            continue
        if tag and tag not in (finding.get("tags") or []):
            continue
        if wanted_address and finding.get("address") != wanted_address:
            continue
        if lowered:
            haystack = " ".join([
                str(finding.get("name") or ""),
                str(finding.get("note") or ""),
                str(finding.get("address") or ""),
            ]).lower()
            if lowered not in haystack:
                continue
        out.append(finding)

    return {"success": True,
            "result": {"ledger": ledger, "count": len(out),
                       "total": len(findings), "findings": out}}


@mcp.tool()
@text_output
def evidence_export(ledger: str = "default", output: str = "",
                    binary: str = "") -> dict:
    """Export the ledger as a bundle: a document to read and one to read
    with a program.

    Args:
        ledger: The ledger to export (default: "default")
        output: The directory the files go to (default: the current one)
        binary: The binary the findings are about, for the header

    Returns:
        dict: Where the two files are, and how many findings there are
    """
    data = _evidence_load(ledger)
    findings = data.get("findings") or []
    directory = os.path.abspath(os.path.expanduser(output)) if output else os.getcwd()
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as exc:
        return {"success": False,
                "error": {"code": "EVIDENCE_IO", "message": str(exc)}}

    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(ledger or "default")).strip("_") or "default"
    markdown_path = os.path.join(directory, f"{stem}-evidence.md")
    json_path = os.path.join(directory, f"{stem}-evidence.json")

    lines = [f"# {ledger} - evidence\n"]
    if binary:
        lines.append(f"- Binary: `{binary}`")
    lines.append(f"- Exported: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"- Findings: {len(findings)}\n")

    by_kind = {}
    for finding in findings:
        by_kind.setdefault(str(finding.get("kind") or "note"), 0)
        by_kind[str(finding.get("kind") or "note")] += 1
    if by_kind:
        lines.append("| Kind | How many |")
        lines.append("| --- | --- |")
        for kind in sorted(by_kind):
            lines.append(f"| {kind} | {by_kind[kind]} |")
        lines.append("")

    for finding in findings:
        lines.append(f"## {finding.get('id')} - {finding.get('name') or finding.get('kind')}\n")
        lines.append(f"- Kind: {finding.get('kind')}")
        if finding.get("address"):
            lines.append(f"- Address: `{finding.get('address')}`")
        if finding.get("tags"):
            lines.append(f"- Tags: {', '.join(finding.get('tags') or [])}")
        if finding.get("source"):
            lines.append(f"- Source: {finding.get('source')}")
        lines.append(f"- Confidence: {finding.get('confidence', 'medium')}")
        if finding.get("note"):
            lines.append(f"\n{finding.get('note')}")
        if finding.get("code"):
            lines.append("\n```c")
            lines.append(str(finding.get("code")).rstrip())
            lines.append("```")
        lines.append("")

    try:
        with open(markdown_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
        with open(json_path, "w", encoding="utf-8") as handle:
            json.dump({"ledger": ledger, "binary": binary,
                       "exported_at": time.time(), "findings": findings},
                      handle, indent=2, ensure_ascii=False)
    except OSError as exc:
        return {"success": False,
                "error": {"code": "EVIDENCE_IO", "message": str(exc)}}

    return {"success": True,
            "result": {"message": f"the bundle is in {directory}",
                       "markdown": markdown_path, "json": json_path,
                       "findings": len(findings)}}


# ================= Sessions =================
#
# A session is a named working context: the binary, the port that serves
# it, and the state. It survives the shell that opened it.

def _sessions_path() -> str:
    """Where the sessions are kept."""
    return os.path.join(_headless_state_dir(), "sessions.json")


def _sessions_load() -> list:
    """The sessions, as they are on disk."""
    try:
        with open(_sessions_path(), "r", encoding="utf-8") as handle:
            data = json.load(handle)
        sessions = data.get("sessions") if isinstance(data, dict) else None
        return sessions if isinstance(sessions, list) else []
    except (OSError, ValueError):
        return []


def _sessions_save(sessions: list) -> None:
    """Write the sessions."""
    try:
        with open(_sessions_path(), "w", encoding="utf-8") as handle:
            json.dump({"sessions": sessions}, handle, indent=2, ensure_ascii=False)
    except OSError:
        pass


def _session_id(name: str, created_at: float) -> str:
    """A short, stable ID for a session."""
    digest = hashlib.sha256(f"{name}:{created_at}".encode("utf-8")).hexdigest()
    return f"s-{digest[:8]}"


@mcp.tool()
@text_output
def session_open(binary: str, name: str = "", port: int = HEADLESS_DEFAULT_PORT,
                 timeout: int = 900, raw: StrictBool = False,
                 language_id: str | None = None, image_base: str | None = None,
                 compiler_spec: str | None = None) -> dict:
    """Open a session on a binary: analyse it and keep it available.

    A session is a named working context - the binary, the port that
    serves it and the state of the work. It outlives the call that opened
    it, and the tools keep working on it until it is closed.

    Args:
        binary: The file to analyse
        name: What to call the session (default: the name of the binary)
        port: The port to serve on (default: 8192)
        timeout: Seconds to wait for the API (default: 900)
        raw: Force BinaryLoader import; requires language_id and image_base.
        language_id: Full native Ghidra language ID.
        image_base: Unsigned image address, decimal or 0x hex.
        compiler_spec: Native compiler spec ID; omitted uses the language default.

    Returns:
        dict: The session, with its ID and the port it serves on
    """
    try:
        options = _core_normalize_raw_import(raw, language_id, image_base, compiler_spec)
    except ValueError as exc:
        return {"success": False,
                "error": {"code": "HEADLESS_INVALID_ARGUMENT", "message": str(exc)}}
    path = os.path.abspath(os.path.expanduser(binary))
    if options:
        path = os.path.realpath(path)
    label = name or _headless_slug(path)
    sessions = _sessions_load()
    for session in sessions:
        if session.get("name") == label:
            return {"success": False,
                    "error": {"code": "SESSION_ALREADY",
                              "message": f"there is already a session named '{label}'"}}

    started = _headless_start_raw(path, port, timeout, **options)
    if not started.get("success"):
        return started

    created = time.time()
    session = {
        "id": _session_id(label, created),
        "name": label,
        "binary": path,
        "port": int(port),
        "provider": "ghidra",
        "state": "running",
        "pid": started.get("result", {}).get("pid", 0),
        "project": started.get("result", {}).get("project", ""),
        "created_at": created,
        "updated_at": created,
        "extra": {},
        **options,
    }
    if options:
        result = started.get("result", {})
        project = result.get("project", "")
        session["extra"] = {
            "project_dir": result.get("project_dir", os.path.dirname(project)),
            "project_name": result.get("project_name", os.path.basename(project)),
        }
    sessions.append(session)
    _sessions_save(sessions)
    return {"success": True, "result": {"message": f"the session '{label}' is open",
                                        "session": session}}


@mcp.tool()
@text_output
def session_list() -> dict:
    """The sessions that are open, and the ones that were closed.

    Returns:
        dict: Every session, with its state
    """
    sessions = _sessions_load()
    for session in sessions:
        pid = int(session.get("pid") or 0)
        if session.get("state") == "running" and pid and not _headless_process_alive(pid):
            session["state"] = "stopped"
    _sessions_save(sessions)
    return {"success": True, "result": {"count": len(sessions), "sessions": sessions}}


@mcp.tool()
@text_output
def session_close(session_id: str) -> dict:
    """Close a session, saving the analysis on its way out.

    Args:
        session_id: The ID of the session, as "session_list" shows it

    Returns:
        dict: Whether the session was closed and whether it was saved
    """
    sessions = _sessions_load()
    for session in sessions:
        if session.get("id") != session_id:
            continue
        if session.get("state") != "running":
            return {"success": False,
                    "error": {"code": "SESSION_NOT_RUNNING",
                              "message": f"the session '{session.get('name')}' is "
                                         f"not running"}}
        port = int(session.get("port") or HEADLESS_DEFAULT_PORT)
        stopped = (_headless_stop_raw(port, session=session) if session.get("repository_profile")
                   else _headless_stop_raw(port))
        if not stopped.get("success"):
            return stopped
        if session.get("repository_profile"):
            result = stopped.get("result", {})
            session.setdefault("extra", {}).update(
                saved=result.get("saved"), checked_in=result.get("checked_in"),
                confirmation_unknown=result.get("confirmation_unknown", True))
        session["state"] = "stopped"
        session["updated_at"] = time.time()
        _sessions_save(sessions)
        return {"success": True,
                "result": {"message": f"the session '{session.get('name')}' was closed",
                           "session": session, "stopped": stopped}}

    return {"success": False,
            "error": {"code": "SESSION_NO_SUCH",
                      "message": f"no session with the ID '{session_id}'"}}


# ================= Background tasks (I7) =================

@mcp.tool()
@text_output
def tasks_list() -> dict:
    """List the background tasks started with async_mode=True

    The registry lives in this bridge process, like the Kuna export jobs: a
    task started by a previous bridge is not addressable here.

    Returns:
        dict: Every task with its id, kind, status and elapsed time
    """
    with _bg_tasks_lock:
        tasks = [_task_view(record) for record in
                 sorted(_bg_tasks.values(), key=lambda r: r["id"])]
    return {"success": True, "result": {"count": len(tasks), "tasks": tasks}}


@mcp.tool()
@text_output
def tasks_get(task_id: str) -> dict:
    """Get the status and outcome of a background task

    Args:
        task_id: The task ID returned by the async_mode call (e.g. "T-0001")

    Returns:
        dict: The task view — status working/completed/failed/cancelled,
              elapsed seconds, and the result once it has one
    """
    with _bg_tasks_lock:
        record = _bg_tasks.get(task_id)
        if record is None:
            return {"success": False,
                    "error": {"code": "TASK_NOT_FOUND",
                              "message": f"no task with the ID '{task_id}' "
                                         f"(tasks live in the bridge process "
                                         f"that started them)"}}
        view = _task_view(record)
    return {"success": True, "result": view}


@mcp.tool()
@text_output
def tasks_cancel(task_id: str) -> dict:
    """Stop waiting for a background task

    Cancelling marks the task and frees the caller. The work already sent to
    the server is not interrupted — a batch keeps decompiling server-side and
    a headless run keeps running (that is what headless_stop is for); what
    cancel stops is the waiting, and the task's result is discarded when it
    arrives.

    Args:
        task_id: The task ID returned by the async_mode call (e.g. "T-0001")

    Returns:
        dict: The task view after the cancel was requested
    """
    with _bg_tasks_lock:
        record = _bg_tasks.get(task_id)
        if record is None:
            return {"success": False,
                    "error": {"code": "TASK_NOT_FOUND",
                              "message": f"no task with the ID '{task_id}'"}}
        if record["status"] == "working":
            record["cancel_requested"] = True
        view = _task_view(record)
    return {"success": True, "result": view}


# ================= Progressive tool discovery (I15) =================
# 116 tools in one list degrade tool selection: an agent that has to pick
# from everything picks worse. The bridge groups them by workflow and can
# load only the groups a session asked for (`GHYDRA_TOOL_GROUPS=core,functions`
# or at runtime with tools_load_group). The four tools_* meta-tools are always
# loaded, and the full catalogue stays searchable even when a tool is hidden.

# ================= Reproducible runbooks and analysis diff (R6) =================
# The bridge is a standalone script and must not import the ghydra package, so
# the runbook and diff logic is duplicated from ghydra/runbook.py and
# ghydra/diff.py. test_runbook.py asserts the two sides agree.

RUNBOOK_VERSION = 1
_RUNBOOK_VOLATILE_KEYS = ("id", "timestamp", "instance", "_links", "api_links")
_DIFF_PAGE_LIMIT = 1000
_DIFF_MAX_PAGES = 20
#: Defined once, in the core (I1).
_DIFF_PROGRAM_FIELDS = _CORE_DIFF_PROGRAM_FIELDS


def _runbook_canonical(value: Any) -> str:
    """Delegates to the generated core (I1): one definition, two surfaces."""
    return _core_canonical(value)


def _runbook_digest(value: Any) -> str:
    """Delegates to the generated core (I1)."""
    return _core_digest(value)


def _runbook_stable_result(envelope: Any) -> Any:
    """Delegates to the generated core (I1), with the runbook's key set."""
    return _core_stable_result(envelope, _RUNBOOK_VOLATILE_KEYS)


def _runbook_load_steps(steps: str) -> list:
    """The steps to record: JSON text, or the path of a JSON file.

    A tool parameter that takes a nested object is declared as text because a
    client flattens what is nested; the same rule makes a file path and an
    inline document the same parameter.
    """
    text = (steps or "").strip()
    if not text:
        raise ValueError("steps is required")
    if not text.startswith(("[", "{")):
        try:
            with open(text, encoding="utf-8") as handle:
                text = handle.read()
        except OSError as exc:
            raise ValueError(f"cannot read {steps}: {exc}") from exc
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"steps is not valid JSON: {exc}") from exc
    # The rules live in the generated core (I1): one definition, two surfaces.
    # _CoreBadSteps/_CoreBadEntry subclass ValueError, which is what this
    # function's callers already catch.
    return _core_validate_steps(data)


def _runbook_program(port: int) -> dict:
    response = safe_get(port, "program")
    payload = response.get("result") if isinstance(response, dict) else None
    return _core_cache_fingerprint(payload)


def _runbook_call(port: int, step: dict) -> dict:
    method = step["method"]
    endpoint = step["endpoint"]
    params = step.get("params")
    payload = step.get("payload")
    if method == "GET":
        return safe_get(port, endpoint, params)
    # safe_post/safe_patch/safe_put pop "headers" from the payload, so a copy
    # goes in: the runbook must not lose what it recorded.
    body = dict(payload) if isinstance(payload, dict) else (payload or {})
    # The parameters travel with the step: a POST BSim step carries its address
    # and its dry-run arguments there, and dropping them made the replay a
    # different request from the one that was recorded.
    if method == "POST":
        return safe_post(port, endpoint, body, params=params)
    if method == "PATCH":
        return safe_patch(port, endpoint, body, params=params)
    if method == "PUT":
        return safe_put(port, endpoint, body, params=params)
    return safe_delete(port, endpoint, params=params)


def _runbook_record(port: int, steps: list) -> dict:
    header = {"runbook": RUNBOOK_VERSION, "created": int(time.time()),
              "program": _runbook_program(port), "steps": len(steps)}
    entries = []
    for index, step in enumerate(steps, start=1):
        response = _runbook_call(port, step)
        ok = bool(isinstance(response, dict) and response.get("success", False))
        code = None
        if not ok and isinstance(response, dict):
            error = response.get("error")
            if isinstance(error, dict):
                code = error.get("code")
        entries.append({
            "step": index,
            "request": {key: step[key] for key in
                        ("method", "endpoint", "params", "payload")
                        if step.get(key) is not None},
            "ok": ok, "code": code,
            "digest": _runbook_digest(_runbook_stable_result(response)),
        })
    return {"header": header, "entries": entries}


def _runbook_save(document: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(_runbook_canonical(document["header"]) + "\n")
        for entry in document["entries"]:
            handle.write(_runbook_canonical(entry) + "\n")


def _runbook_load(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        lines = [line for line in handle.read().splitlines() if line.strip()]
    if not lines:
        raise ValueError(f"{path} is empty")
    header = json.loads(lines[0])
    if not isinstance(header, dict) or "runbook" not in header:
        raise ValueError(f"{path}: the first line is not a runbook header")
    if header.get("runbook") != RUNBOOK_VERSION:
        raise ValueError(f"runbook version {header.get('runbook')!r} is not supported")
    entries = []
    for line in lines[1:]:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    return {"header": header, "entries": entries}


def _runbook_replay(port: int, document: dict) -> dict:
    recorded = document.get("entries") or []
    now = _runbook_program(port)
    recorded_program = (document.get("header") or {}).get("program") or {}
    program_changed = bool(recorded_program and now
                           and _runbook_canonical(recorded_program)
                           != _runbook_canonical(now))
    results = []
    for entry in recorded:
        request = entry.get("request") or {}
        step = {"method": request.get("method") or "GET",
                "endpoint": request.get("endpoint") or "",
                "params": request.get("params"), "payload": request.get("payload")}
        response = _runbook_call(port, step)
        ok = bool(isinstance(response, dict) and response.get("success", False))
        if not ok:
            error = response.get("error") if isinstance(response, dict) else None
            results.append({"step": entry.get("step"),
                            "endpoint": step["endpoint"], "status": "failed",
                            "code": (error or {}).get("code") if isinstance(error, dict) else None,
                            "reason": (error or {}).get("message") if isinstance(error, dict) else None})
            continue
        current = _runbook_digest(_runbook_stable_result(response))
        results.append({
            "step": entry.get("step"), "endpoint": step["endpoint"],
            "status": "identical" if current == entry.get("digest") else "changed",
            "digest_recorded": entry.get("digest"), "digest_current": current,
        })
    changed = [item for item in results if item["status"] == "changed"]
    failed = [item for item in results if item["status"] == "failed"]
    return {"success": True, "result": {
        "steps": results, "total": len(results),
        "identical": len(results) - len(changed) - len(failed),
        "changed": len(changed), "failed": len(failed),
        "program_changed": program_changed,
        "recorded_program": recorded_program, "current_program": now,
        "ok": not changed and not failed}}


def _diff_page(port: int, endpoint: str, keys=("name", "value")) -> dict:
    """A listing read to its end, saying whether it was read completely."""
    items = []
    complete = True
    offset = 0
    for _page_number in range(_DIFF_MAX_PAGES):
        response = safe_get(port, endpoint, {"offset": offset, "limit": _DIFF_PAGE_LIMIT})
        if not isinstance(response, dict) or not response.get("success", False):
            return {"items": items, "complete": False, "error": True}
        payload = response.get("result")
        page = payload if isinstance(payload, list) else []
        items.extend(page)
        meta = response.get("meta") or {}
        total = meta.get("total") if isinstance(meta, dict) else None
        if not page or len(page) < _DIFF_PAGE_LIMIT:
            break
        if isinstance(total, int) and len(items) >= total:
            break
        offset += len(page)
    else:
        complete = False
    names = []
    for item in items:
        if not isinstance(item, dict):
            continue
        for key in keys:
            value = item.get(key)
            if isinstance(value, str) and value:
                names.append(value)
                break
    return {"items": items, "complete": complete, "error": False, "names": names}


def _diff_collect(port: int, include_strings: bool = True) -> dict:
    response = safe_get(port, "program")
    payload = response.get("result") if isinstance(response, dict) else None
    program = _core_cache_fingerprint(payload)
    functions_page = _diff_page(port, "functions")
    functions = [{"address": str(item.get("address") or ""),
                  "name": item.get("name"), "size": item.get("size")}
                 for item in functions_page["items"] if isinstance(item, dict)]
    imports_page = _diff_page(port, "symbols/imports", ("name", "label", "symbol"))
    if include_strings:
        strings_page = _diff_page(port, "strings", ("value", "name", "string"))
    else:
        strings_page = {"items": [], "complete": True, "error": False, "names": []}
    return {"program": program, "functions": functions,
            "functions_complete": functions_page["complete"],
            "imports": sorted(set(imports_page["names"])),
            "imports_complete": imports_page["complete"],
            "strings": sorted(set(strings_page["names"])),
            "strings_complete": strings_page["complete"]}


def _diff_names(before: set, after: set) -> dict:
    """Delegates to the generated core (I1)."""
    return _core_diff_names(before, after)


def _diff_snapshots(a: dict, b: dict) -> dict:
    """Delegates to the generated core (I1): one comparison, two surfaces."""
    return _core_diff_snapshots(a, b)


@mcp.tool()
@text_output
def runbook_record(steps: str, output: str | None = None,
                   port: int | None = None) -> dict:
    """Record a reproducible sequence of API calls into a runbook file

    Each step is called once and its answer digested, so a later replay can say
    what changed. The runbook is JSONL and diffs well in git.

    Args:
        steps: JSON text (or the path of a JSON file) with the steps: a list of
            {"endpoint": "...", "method": "GET|POST|PATCH|PUT|DELETE",
             "params": {...}, "payload": {...}}
        output: Where to write the runbook (default: CWD/runbook.ghydrarb.jsonl)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The path written, the step count and the steps that failed
    """
    port = _get_instance_port(port)
    try:
        parsed = _runbook_load_steps(steps)
    except ValueError as exc:
        return {"success": False, "error": {"code": "RUNBOOK_BAD_STEPS",
                                            "message": str(exc)}}
    document = _runbook_record(port, parsed)
    target = output or os.path.join(os.getcwd(), "runbook.ghydrarb.jsonl")
    try:
        _runbook_save(document, target)
    except OSError as exc:
        return {"success": False, "error": {"code": "RUNBOOK_IO",
                                            "message": f"cannot write {target}: {exc}"}}
    failed = [{"step": entry["step"],
               "endpoint": entry["request"].get("endpoint"),
               "code": entry.get("code")}
              for entry in document["entries"] if not entry.get("ok")]
    return {"success": True, "result": {"path": target,
                                        "steps": len(document["entries"]),
                                        "failed": failed}}


@mcp.tool()
@text_output
def runbook_replay(path: str, port: int | None = None) -> dict:
    """Re-run a runbook and report which answers moved

    Args:
        path: The runbook file (.ghydrarb.jsonl) to replay
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Per-step identical/changed/failed, and whether the program changed
    """
    port = _get_instance_port(port)
    try:
        document = _runbook_load(path)
    except (OSError, ValueError) as exc:
        return {"success": False, "error": {"code": "RUNBOOK_BAD_FILE",
                                            "message": str(exc)}}
    return _runbook_replay(port, document)


@mcp.tool()
@text_output
def analysis_diff(b_port: int, include_strings: bool = True,
                  port: int | None = None) -> dict:
    """Compare this instance with another one and report what changed

    Composes the program fingerprint, the functions (by address, with renames
    told apart from additions and removals), the imports and the defined
    strings. A listing that could not be read to its end is reported as a
    floor, never as a removal.

    Args:
        b_port: Port of the instance to compare against
        include_strings: Compare the defined strings (default True)
        port: Specific Ghidra instance port for the left side (optional)

    Returns:
        dict: Functions added/removed/renamed, imports and strings added/removed
    """
    port = _get_instance_port(port)
    left = _diff_collect(port, include_strings=include_strings)
    right = _diff_collect(int(b_port), include_strings=include_strings)
    return {"success": True, "result": _diff_snapshots(left, right)}


# ================= Source-to-sink hypotheses (R5) =================
# Duplicated from ghydra/taint.py: the bridge is a standalone script and must
# not import the ghydra package. test_taint.py asserts the two sides agree.

#: All of these are defined once, in the generated core (I1).
_TAINT_CALL_OPCODES = _CORE_TAINT_CALL_OPCODES
_TAINT_DISCLAIMER = _CORE_TAINT_DISCLAIMER


def _taint_result(envelope: Any) -> Any:
    if isinstance(envelope, dict) and envelope.get("success", False):
        return envelope.get("result")
    return None


def _taint_resolve_name(port: int, name: str) -> dict:
    addresses = []
    references = []
    function = _taint_result(safe_get(port, f"functions/by-name/{quote(name)}"))
    if isinstance(function, dict) and function.get("address"):
        addresses.append(str(function["address"]))
    xrefs = _taint_result(safe_get(port, f"xrefs/to-name/{quote(name)}",
                                   {"limit": 1000}))
    # `XrefResource.getRefsToName()` answers `{name, symbols, references, total}`,
    # not a list: testing `isinstance(xrefs, list)` skipped every real reference.
    if isinstance(xrefs, dict):
        xrefs = xrefs.get("references")
    for item in xrefs if isinstance(xrefs, list) else []:
        if not isinstance(item, dict):
            continue
        reference = {
            "from_address": item.get("fromAddress") or item.get("from_address"),
            "to_address": item.get("toAddress") or item.get("to_address"),
            "type": (item.get("refType") or item.get("type")
                     or item.get("ref_type")),
            "function": item.get("fromFunction") or item.get("function"),
            "function_address": (item.get("fromFunctionAddress")
                                 or item.get("from_function_address")),
        }
        references.append(reference)
        if reference["to_address"]:
            addresses.append(str(reference["to_address"]))
    return {"name": name, "addresses": list(dict.fromkeys(addresses)),
            "references": references}


def _taint_calls_in_function(port: int, function_address: str) -> list:
    payload = _taint_result(safe_get(port, f"functions/{function_address}/pcode"))
    if not isinstance(payload, dict):
        return []
    operations = payload.get("operations")
    if not isinstance(operations, list):
        return []
    calls = []
    for op in operations:
        if not isinstance(op, dict):
            continue
        if op.get("opcode") not in _TAINT_CALL_OPCODES:
            continue
        inputs = op.get("inputs") or []
        calls.append({"at": str(op.get("address") or ""),
                      "target": str(inputs[0]) if inputs else "",
                      "inputs": [str(value) for value in inputs]})
    return calls


def _taint_site_for(calls: list, wanted: str, wanted_name: str):
    """Delegates to the generated core (I1)."""
    return _core_taint_site_for(calls, wanted, wanted_name)


def _taint_function_of(port: int, address: str) -> dict:
    payload = _taint_result(safe_get(port, f"functions/containing/{quote(address)}"))
    if isinstance(payload, dict):
        return payload
    return {}


def _taint_call_path(port: int, source_function: str, sink_function: str,
                     max_depth: int = 8) -> dict:
    payload = _taint_result(safe_get(port, "analysis/call-path",
                                     {"from": source_function,
                                      "to": sink_function,
                                      "max_depth": max_depth}))
    return payload if isinstance(payload, dict) else {}


def _taint_address_key(address: str) -> tuple:
    """Delegates to the generated core (I1)."""
    return _core_taint_address_key(address)


def _taint_functions_referencing(port: int, info: dict,
                                 examined: list) -> dict:
    found = {}
    for reference in info.get("references") or []:
        address = reference.get("from_address")
        if not address:
            continue
        function_address = reference.get("function_address")
        if not function_address:
            function = reference.get("function")
            if isinstance(function, dict):
                function_address = (function.get("address")
                                    or function.get("entry"))
            elif isinstance(function, str) and _core_taint_looks_like_address(
                    function):
                function_address = function
        if not function_address:
            containing = _taint_function_of(port, str(address))
            function_address = containing.get("address") or containing.get("entry")
        if function_address:
            found[str(function_address)] = info["name"]
    for address in info.get("addresses") or []:
        if not address or str(address) in found:
            continue
        containing = _taint_function_of(port, str(address))
        function_address = containing.get("address") or containing.get("entry")
        if function_address:
            found[str(function_address)] = info["name"]
    examined.extend(found.keys())
    return found


def _taint_find_hypotheses(port: int, source: str, sink: str,
                           max_depth: int = 8) -> dict:
    source_info = _taint_resolve_name(port, source)
    sink_info = _taint_resolve_name(port, sink)
    examined = []
    hypotheses = []
    source_functions = _taint_functions_referencing(port, source_info, examined)
    sink_functions = _taint_functions_referencing(port, sink_info, examined)

    for function_address in sorted(set(source_functions) & set(sink_functions)):
        calls = _taint_calls_in_function(port, function_address)
        source_at = _taint_site_for(calls, (source_info["addresses"] or [""])[0], source)
        sink_at = _taint_site_for(calls, (sink_info["addresses"] or [""])[0], sink)
        if not source_at or not sink_at:
            continue
        if _taint_address_key(sink_at) <= _taint_address_key(source_at):
            hypotheses.append({
                "confidence": "weak",
                "reason": "the sink call precedes the source call in this function",
                "source_call": source_at, "sink_call": sink_at,
                "hops": [function_address]})
            continue
        hypotheses.append({
            "confidence": "direct",
            "reason": "source and sink are called in the same function, sink after source",
            "source_call": source_at, "sink_call": sink_at,
            "hops": [function_address]})

    for source_function in sorted(set(source_functions) - set(sink_functions)):
        for sink_function in sorted(sink_functions):
            path = _taint_call_path(port, source_function, sink_function, max_depth)
            hops = path.get("path") or []
            if not hops:
                continue
            if path.get("truncated"):
                hypotheses.append({
                    "confidence": "weak",
                    "reason": "the call-path search hit its cap; a path was not proven",
                    "source_call": None, "sink_call": None,
                    "hops": [str(hop) for hop in hops]})
                continue
            hypotheses.append({
                "confidence": "reachable",
                "reason": f"a call path connects the source's function to the sink's "
                          f"({len(hops)} hop(s))",
                "source_call": None, "sink_call": None,
                "hops": [str(hop) for hop in hops]})

    return {
        "source": {"name": source, "addresses": source_info["addresses"],
                   "sites": len(source_info["references"])},
        "sink": {"name": sink, "addresses": sink_info["addresses"],
                 "sites": len(sink_info["references"])},
        "hypotheses": hypotheses,
        "functions_examined": len(set(examined)),
        "max_depth": max_depth,
        "disclaimer": _TAINT_DISCLAIMER}


def _taint_summarize(report: dict) -> dict:
    """Delegates to the generated core (I1)."""
    return _core_taint_summarize(report)


@mcp.tool()
@text_output
def analysis_taint(source: str, sink: str, max_depth: int = 8,
                   port: int | None = None) -> dict:
    """Hypothesise whether data from a source reaches a dangerous sink

    Composes the references to each name, the pcode of the functions that call
    them and the call graph. The answer is a set of hypotheses with evidence
    addresses and a confidence - not proof of exploitability, and no finding is
    not proof of safety.

    Args:
        source: Where the data enters (e.g. recv, ReadFile)
        sink: Where it would be dangerous (e.g. system, WinExec)
        max_depth: How many call hops to look for (default 8)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: Hypotheses with confidence, source and sink call sites, and hops
    """
    port = _get_instance_port(port)
    return {"success": True,
            "result": _taint_find_hypotheses(port, source, sink, max_depth)}


# ================= Mission mode (R8) =================
# Duplicated from ghydra/mission.py: the bridge is a standalone script and must
# not import the ghydra package. test_mission.py asserts the two sides agree on
# the hints, the findings and the budget.

_MISSION_VERSION = 1
#: The hint patterns are generated from ghydra/core/hints.py (I1).
_MISSION_HINT_PATTERNS = _CORE_HINT_PATTERNS


def _mission_parse_goal(goal: str) -> dict:
    """Delegates to the generated core (I1)."""
    return _core_parse_goal(goal)


def _mission_dir() -> str:
    base = os.environ.get("GHYDRA_STATE_DIR")
    root = base if base else os.path.join(os.path.expanduser("~"), ".ghydra")
    path = os.path.join(root, "missions")
    os.makedirs(path, exist_ok=True)
    return path


class _MissionBudget:
    def __init__(self, max_calls: int, max_tokens: int):
        self.max_calls = max(1, int(max_calls))
        self.max_tokens = max(1, int(max_tokens))
        self.calls = 0
        self.tokens = 0
        self.started = time.time()

    def exhausted(self):
        """Delegates the order of the limits to the generated core (I1)."""
        return _core_mission_budget_exhausted(
            self.calls, self.max_calls, self.tokens, self.max_tokens,
            time.time() - self.started)

    def spend(self, payload) -> None:
        """The count is the core's; the clock and the calls stay here."""
        self.calls += 1
        self.tokens += _core_mission_tokens_of(payload)

    def as_dict(self) -> dict:
        return _core_mission_budget_row(
            self.calls, self.max_calls, self.tokens, self.max_tokens,
            time.time() - self.started)


class _Mission:
    """The state a bridge-side mission carries."""

    def __init__(self, goal: str, budget: _MissionBudget, port: int):
        self.goal = goal
        self.id = f"m{int(time.time())}"
        self.budget = budget
        self.port = port
        self.hints = _mission_parse_goal(goal)
        self.findings = []
        self.steps = []
        self.skipped = []
        self.program = {}
        self.failed = None

    def add_finding(self, kind: str, title: str, detail: str = "",
                    confidence: str = "medium", evidence=None,
                    status: str = "open") -> dict:
        finding = {"id": f"EV-{len(self.findings) + 1:04d}", "kind": kind,
                   "title": title, "detail": detail, "confidence": confidence,
                   "status": status, "evidence": evidence or []}
        self.findings.append(finding)
        return finding

    def add_unknown(self, question: str, reason: str) -> dict:
        return self.add_finding("unknown", question, reason,
                                confidence="low", status="unknown")

    def evidence(self, endpoint: str, payload, params=None) -> dict:
        return {"endpoint": endpoint, "params": params,
                "digest": _runbook_digest(_runbook_stable_result(payload))}

    def as_dict(self) -> dict:
        return {"mission": _MISSION_VERSION, "id": self.id, "goal": self.goal,
                "hints": self.hints, "program": self.program,
                "findings": self.findings, "steps": self.steps,
                "skipped": self.skipped, "failed": self.failed,
                "budget": self.budget.as_dict()}


def _mission_get(mission: _Mission, endpoint: str, params=None):
    reason = mission.budget.exhausted()
    if reason:
        raise _MissionBudgetSpent(reason)
    response = safe_get(mission.port, endpoint, params)
    mission.budget.spend(response)
    return response


class _MissionBudgetSpent(Exception):
    pass


def _mission_result(envelope):
    if isinstance(envelope, dict) and envelope.get("success", False):
        return envelope.get("result")
    return None


def _mission_error_code(envelope) -> str:
    if isinstance(envelope, dict):
        error = envelope.get("error")
        if isinstance(error, dict):
            return str(error.get("code") or "UNKNOWN")
    return "UNKNOWN"


def _mission_step_overview(mission: _Mission) -> None:
    envelope = _mission_get(mission, "program")
    payload = _mission_result(envelope)
    if not isinstance(payload, dict):
        mission.failed = "MISSION_NO_PROGRAM"
        mission.add_unknown("What is this binary?",
                            f"the program could not be read ({_mission_error_code(envelope)})")
        return
    mission.program = _core_cache_fingerprint(payload)
    mission.add_finding("data", "Program fingerprint",
                        json.dumps(mission.program, ensure_ascii=False),
                        confidence="high",
                        evidence=[mission.evidence("program", envelope)])


def _mission_step_capabilities(mission: _Mission) -> None:
    imports_envelope = _mission_get(mission, "symbols/imports", {"limit": 1000})
    strings_envelope = _mission_get(mission, "strings", {"limit": 1000})
    report = build_capability_report({"success": True, "result": mission.program},
                                    imports_envelope, strings_envelope,
                                    include_strings=True)
    leads = report.get("findings") or []
    if not isinstance(leads, list) or not leads:
        mission.add_unknown("What does this binary do?",
                            "no ATT&CK/MBC lead matched the imports or strings")
        return
    for lead in leads[:10]:
        if not isinstance(lead, dict):
            continue
        mission.add_finding(
            "data", str(lead.get("technique") or lead.get("name") or "capability lead"),
            json.dumps(lead.get("evidence") or lead, ensure_ascii=False),
            confidence=str(lead.get("confidence") or "medium"),
            evidence=[mission.evidence("symbols/imports", imports_envelope),
                      mission.evidence("strings", strings_envelope)])


def _mission_step_taint(mission: _Mission) -> None:
    source = mission.hints.get("source")
    sink = mission.hints.get("sink")
    if not source or not sink:
        mission.add_unknown(
            "Does untrusted data reach a dangerous sink?",
            "the goal names no source and sink, so no hypothesis was formed")
        return
    report = _taint_find_hypotheses(mission.port, source, sink)
    hypotheses = report.get("hypotheses") or []
    if not hypotheses:
        mission.add_unknown(
            f"Does data from {source} reach {sink}?",
            "no source-to-sink path was found; the search is linear and "
            "bounded, so this is not proof of safety")
        return
    for hypothesis in hypotheses[:10]:
        mission.add_finding(
            "vulnerability",
            f"{source} -> {sink} ({hypothesis.get('confidence')})",
            str(hypothesis.get("reason") or ""),
            confidence="high" if hypothesis.get("confidence") == "direct" else "medium",
            evidence=[mission.evidence("analysis/call-path",
                                       {"path": hypothesis.get("hops")},
                                       {"from": source, "to": sink})])


def _mission_step_address(mission: _Mission) -> None:
    address = mission.hints.get("address")
    if not address:
        return
    envelope = _mission_get(mission, f"inspect/address/{address}")
    payload = _mission_result(envelope)
    if not isinstance(payload, dict):
        mission.add_unknown(f"What is at {address}?",
                            f"the address could not be inspected ({_mission_error_code(envelope)})")
        return
    mission.add_finding("xref", f"Address context at {address}",
                        json.dumps(payload, ensure_ascii=False)[:2000],
                        confidence="high",
                        evidence=[mission.evidence(f"inspect/address/{address}", envelope)])


_MISSION_STEPS = (
    ("overview", _mission_step_overview),
    ("capabilities", _mission_step_capabilities),
    ("taint", _mission_step_taint),
    ("address", _mission_step_address),
)


def _mission_run(mission: _Mission) -> _Mission:
    for index, (name, step) in enumerate(_MISSION_STEPS):
        if mission.failed:
            mission.skipped.extend(other for other, _ in _MISSION_STEPS[index:])
            break
        reason = mission.budget.exhausted()
        if reason:
            mission.skipped.extend(other for other, _ in _MISSION_STEPS[index:])
            mission.add_unknown("Was the whole plan run?",
                                f"{reason}; the steps "
                                f"{', '.join(other for other, _ in _MISSION_STEPS[index:])} "
                                f"were not run")
            break
        try:
            step(mission)
            mission.steps.append({"step": name, "status": "done"})
        except _MissionBudgetSpent as exc:
            mission.skipped.append(name)
            mission.add_unknown("Was the whole plan run?", str(exc))
            break
    return mission


def _mission_verify(mission: _Mission) -> dict:
    checked = 0
    for finding in mission.findings:
        if finding.get("status") == "unknown" or not finding.get("evidence"):
            continue
        verified = True
        for item in finding["evidence"]:
            if item.get("endpoint") == "analysis/call-path":
                continue
            checked += 1
            response = safe_get(mission.port, item["endpoint"], item.get("params"))
            current = _runbook_digest(_runbook_stable_result(response))
            if current != item.get("digest"):
                verified = False
        finding["status"] = "verified" if verified else "unverified"
    unverified = [f["id"] for f in mission.findings if f["status"] == "unverified"]
    return {"checked": checked,
            "verified": sum(1 for f in mission.findings if f["status"] == "verified"),
            "unverified": unverified, "ok": not unverified}


def _mission_markdown(mission: _Mission, verification) -> str:
    """Delegates the rendering to the generated core (I1)."""
    return _core_mission_dossier(
        mission.goal, mission.id, mission.program, mission.hints,
        mission.budget.as_dict(), mission.failed, mission.skipped,
        mission.findings, verification)


@mcp.tool()
@text_output
def mission_start(goal: str, max_calls: int = 60, max_tokens: int = 200000,
                  output: str | None = None, verify: bool = True,
                  port: int | None = None) -> dict:
    """Run an objective against the binary and produce an auditable dossier

    Runs a plan - program fingerprint, capability leads, source-to-sink
    hypotheses, address context - against a hard budget. It asks nothing: a
    doubt becomes an ``unknown`` finding. Before keeping a conclusion it
    re-reads its evidence and compares the digests, so a finding whose evidence
    moved is reported as ``unverified``.

    Args:
        goal: The objective, in words (source, sink, address and function hints
            are read from the text)
        max_calls: How many API calls the mission may spend (default 60)
        max_tokens: Approximate token budget for the answers (default 200000)
        output: Write the dossier here (default: ~/.ghydra/missions/<id>.md)
        verify: Re-read the evidence before keeping a conclusion (default True)
        port: Specific Ghidra instance port (optional)

    Returns:
        dict: The dossier text, where it was written, and the verification
    """
    port = _get_instance_port(port)
    mission = _Mission(str(goal or ""), _MissionBudget(max_calls, max_tokens), port)
    _mission_run(mission)
    verification = _mission_verify(mission) if verify else None
    dossier = _mission_markdown(mission, verification)
    target = output or os.path.join(_mission_dir(), f"{mission.id}.md")
    try:
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(dossier)
    except OSError as exc:
        return {"success": False,
                "error": {"code": "MISSION_IO",
                          "message": f"cannot write {target}: {exc}"}}
    return {"success": True,
            "result": {"id": mission.id, "dossier": dossier, "path": target,
                       "verification": verification,
                       "unverified": (verification or {}).get("unverified") or [],
                       "mission": mission.as_dict()}}


# ================= Decompile cache (I11) =================
# Duplicated from ghydra/cache.py: the bridge is a standalone script and must
# not import the ghydra package. test_cache.py asserts the two sides agree on
# the identity, the key and the stored shape.

#: The version comes from the core (I1): one bump retires every entry.
_CACHE_VERSION = _CORE_CACHE_VERSION
_CACHE_DEFAULT_MAX_BYTES = 50_000_000
_CACHE_DEFAULT_MAX_AGE = 24 * 60 * 60
#: Both defined once, in the core (I1).
_CACHE_IDENTITY_FIELDS = _CORE_CACHE_IDENTITY_FIELDS
_CACHE_STATISTIC_FIELDS = _CORE_CACHE_STATISTIC_FIELDS


def _cache_canonical(value: Any) -> str:
    """Delegates to the generated core (I1)."""
    return _core_canonical(value)


def _cache_digest(value: Any) -> str:
    """Delegates to the generated core (I1)."""
    return _core_digest(value)


def _cache_root() -> str:
    base = os.environ.get("GHYDRA_STATE_DIR")
    root = base if base else os.path.join(os.path.expanduser("~"), ".ghydra")
    return os.path.join(root, "cache")


def _cache_entries_dir() -> str:
    return os.path.join(_cache_root(), f"v{_CACHE_VERSION}")


def _cache_program_identity(port: int) -> dict:
    """Delegates the identity's definition to the generated core (I1)."""
    response = safe_get(port, "program")
    payload = response.get("result") if isinstance(response, dict) else None
    return _core_cache_identity(payload)


def _cache_key(identity: dict, kind: str, request: dict) -> str:
    """Delegates to the generated core (I1): same key on both surfaces."""
    return _core_cache_key(identity, kind, request)


def _cache_entry_path(key: str) -> str:
    return os.path.join(_cache_entries_dir(), key[:2], f"{key}.json")


def _cache_get(key: str, max_age: int = _CACHE_DEFAULT_MAX_AGE):
    try:
        with open(_cache_entry_path(key), encoding="utf-8") as handle:
            entry = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(entry, dict):
        return None
    created = entry.get("created")
    if not isinstance(created, (int, float)):
        return None
    if max_age > 0 and time.time() - created > max_age:
        return None
    if not isinstance(entry.get("response"), dict):
        return None
    return entry


def _cache_put(key: str, identity: dict, kind: str, request: dict,
               response: dict, max_bytes: int = _CACHE_DEFAULT_MAX_BYTES) -> bool:
    if not isinstance(response, dict):
        return False
    path = _cache_entry_path(key)
    entry = {"key": key, "created": time.time(), "kind": kind,
             "program": identity, "request": request, "response": response}
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        temporary = path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            handle.write(_cache_canonical(entry))
        os.replace(temporary, path)
    except OSError:
        return False
    _cache_evict(max_bytes)
    return True


def _cache_iter_entries() -> list:
    found = []
    root = _cache_entries_dir()
    if not os.path.isdir(root):
        return found
    for bucket in sorted(os.listdir(root)):
        bucket_path = os.path.join(root, bucket)
        if not os.path.isdir(bucket_path):
            continue
        for name in sorted(os.listdir(bucket_path)):
            if not name.endswith(".json"):
                continue
            path = os.path.join(bucket_path, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            try:
                with open(path, encoding="utf-8") as handle:
                    entry = json.load(handle)
            except (OSError, ValueError):
                entry = {}
            found.append((path, entry if isinstance(entry, dict) else {}, size))
    return found


def _cache_stats() -> dict:
    entries = _cache_iter_entries()
    created = [entry["created"] for _path, entry, _size in entries
               if isinstance(entry.get("created"), (int, float))]
    return {"path": _cache_entries_dir(), "entries": len(entries),
            "bytes": sum(size for _p, _e, size in entries),
            "max_bytes": _CACHE_DEFAULT_MAX_BYTES,
            "oldest": min(created) if created else None,
            "newest": max(created) if created else None,
            "programs": len({_cache_canonical(entry.get("program"))
                             for _p, entry, _s in entries}),
            "kinds": sorted({str(entry.get("kind")) for _p, entry, _s in entries
                             if entry.get("kind")})}


def _cache_clear() -> int:
    removed = 0
    for path, _entry, _size in _cache_iter_entries():
        try:
            os.unlink(path)
            removed += 1
        except OSError:
            continue
    return removed


def _cache_evict(max_bytes: int = _CACHE_DEFAULT_MAX_BYTES) -> int:
    entries = _cache_iter_entries()
    total = sum(size for _p, _e, size in entries)
    if total <= max_bytes:
        return 0
    removed = 0

    def age(item):
        path, entry, _size = item
        created = entry.get("created")
        if isinstance(created, (int, float)):
            return created
        try:
            return os.path.getmtime(path)
        except OSError:
            return 0.0

    for path, _entry, size in sorted(entries, key=age):
        if total <= max_bytes:
            break
        try:
            os.unlink(path)
            total -= size
            removed += 1
        except OSError:
            continue
    return removed


def _cache_get_or_compute(port: int, kind: str, request: dict, compute,
                          identity=None, max_age: int = _CACHE_DEFAULT_MAX_AGE):
    """Serve from the cache, or compute and store. (response, cached)"""
    identity = identity if identity is not None else _cache_program_identity(port)
    if not identity:
        return compute(), False
    key = _cache_key(identity, kind, request)
    if max_age == 0:
        response = compute()
        if isinstance(response, dict) and response.get("success", False):
            _cache_put(key, identity, kind, request, response)
        return response, False
    entry = _cache_get(key, max_age=max_age)
    if entry is not None:
        return entry["response"], True
    response = compute()
    if isinstance(response, dict) and response.get("success", False):
        _cache_put(key, identity, kind, request, response)
    return response, False


@mcp.tool()
@text_output
def cache_stats(port: int | None = None) -> dict:
    """Show what the local decompile cache holds

    The cache is opt-in (``functions_decompile(use_cache=True)``), local only,
    bounded, and keyed on the program the answer belongs to.

    Args:
        port: Unused; accepted for symmetry with the other tools (optional)

    Returns:
        dict: Entries, bytes, programs, kinds and the age of the cache
    """
    return {"success": True, "result": _cache_stats()}


@mcp.tool()
@text_output
def cache_clear(port: int | None = None) -> dict:
    """Remove every cached decompile answer

    Needed when a program is edited in a way the cache cannot see: the server
    exposes no modification counter, so a rename does not change the identity
    the key is built from.

    Args:
        port: Unused; accepted for symmetry with the other tools (optional)

    Returns:
        dict: How many entries were removed
    """
    removed = _cache_clear()
    return {"success": True,
            "result": {"removed": removed,
                       "message": f"Removed {removed} cached entr"
                                  f"{'y' if removed == 1 else 'ies'}."}}


# ================= Fleet queries (R7) =================
# Duplicated from ghydra/fleet.py: the bridge is a standalone script and must
# not import the ghydra package. test_fleet.py asserts the two sides agree.

_FLEET_PAGE_LIMIT = 1000
_FLEET_MAX_PAGES = 5
#: Defined once, in the core (I1).
_FLEET_KINDS = _CORE_FLEET_KINDS
#: Defined once, in the core (I1).
_FLEET_IDENTITY_FIELDS = _CORE_FLEET_IDENTITY_FIELDS


def _fleet_result(envelope):
    if isinstance(envelope, dict) and envelope.get("success", False):
        return envelope.get("result")
    return None


def _fleet_identity_of(program) -> str:
    """Delegates to the generated core (I1)."""
    return _core_fleet_identity_of(program)


def _fleet_collect_member(port: int) -> dict:
    response = safe_get(port, "program")
    program = _fleet_result(response)
    identity = _fleet_identity_of(program)
    if not identity:
        error = (response.get("error") or {}) if isinstance(response, dict) else {}
        code = error.get("code") if isinstance(error, dict) else None
        return {"port": port, "reachable": False, "error": code or "FLEET_NO_PROGRAM"}
    return {"port": port, "reachable": True, "identity": identity,
            "program": program,
            "name": program.get("name") if isinstance(program, dict) else None}


def _fleet_paged_names(port: int, endpoint: str, keys) -> dict:
    names = []
    offset = 0
    complete = True
    for _page in range(_FLEET_MAX_PAGES):
        response = safe_get(port, endpoint, {"offset": offset,
                                            "limit": _FLEET_PAGE_LIMIT})
        if not isinstance(response, dict) or not response.get("success", False):
            return {"names": names, "complete": False, "error": True}
        payload = response.get("result")
        page = payload if isinstance(payload, list) else []
        for item in page:
            if not isinstance(item, dict):
                continue
            for key in keys:
                value = item.get(key)
                if isinstance(value, str) and value:
                    names.append(value)
                    break
        meta = response.get("meta") or {}
        total = meta.get("total") if isinstance(meta, dict) else None
        if not page or len(page) < _FLEET_PAGE_LIMIT:
            break
        if isinstance(total, int) and len(names) >= total:
            break
        offset += len(page)
    else:
        complete = False
    return {"names": names, "complete": complete, "error": False}


def _fleet_ask(port: int, kind: str, target=None) -> dict:
    if kind == "overview":
        response = safe_get(port, "program")
        program = _fleet_result(response)
        if not isinstance(program, dict):
            return {"ok": False, "error": "FLEET_NO_PROGRAM"}
        return {"ok": True, "present": True,
                "detail": {"name": program.get("name"),
                           "path": program.get("executablePath") or program.get("path"),
                           "language": program.get("language"),
                           "statistics": program.get("statistics")}}
    if kind == "has_function":
        response = safe_get(port, f"functions/by-name/{quote(str(target))}")
        payload = _fleet_result(response)
        if isinstance(payload, dict) and payload.get("address"):
            return {"ok": True, "present": True,
                    "detail": {"address": str(payload["address"])}}
        error = (response.get("error") or {}) if isinstance(response, dict) else {}
        code = error.get("code") if isinstance(error, dict) else None
        if code in ("FUNCTION_NOT_FOUND", "SYMBOL_NOT_FOUND", "NOT_FOUND"):
            return {"ok": True, "present": False, "detail": {}}
        return {"ok": False, "error": code or "FLEET_QUERY_FAILED"}
    if kind == "has_import":
        listing = _fleet_paged_names(port, "symbols/imports",
                                    ("name", "label", "symbol"))
        wanted = str(target or "").lower()
        matched = [name for name in listing["names"] if wanted and wanted in name.lower()]
        result = {"ok": not listing["error"], "present": bool(matched),
                  "detail": {"matched": matched[:5]},
                  "complete": listing["complete"]}
        if listing["error"]:
            result["error"] = "FLEET_QUERY_FAILED"
        return result
    if kind == "has_string":
        listing = _fleet_paged_names(port, "strings", ("value", "name", "string"))
        wanted = str(target or "")
        matched = [value for value in listing["names"] if wanted and wanted in value]
        result = {"ok": not listing["error"], "present": bool(matched),
                  "detail": {"matched": matched[:5]},
                  "complete": listing["complete"]}
        if listing["error"]:
            result["error"] = "FLEET_QUERY_FAILED"
        return result
    if kind == "xrefs_to":
        response = safe_get(port, f"xrefs/to-name/{quote(str(target))}")
        payload = _fleet_result(response)
        items = payload if isinstance(payload, list) else []
        meta = response.get("meta") or {} if isinstance(response, dict) else {}
        total = meta.get("total") if isinstance(meta, dict) else None
        count = total if isinstance(total, int) else len(items)
        return {"ok": True, "present": bool(count), "detail": {"count": count}}
    return {"ok": False, "error": f"FLEET_UNKNOWN_KIND: {kind}"}


def _fleet_query(ports, kind: str, target=None) -> dict:
    if kind not in _FLEET_KINDS:
        return {"success": False,
                "error": {"code": "FLEET_UNKNOWN_KIND",
                          "message": "the kinds are: " + ", ".join(_FLEET_KINDS)}}

    # The merge is pure and generated from the core (I1); the I/O stays here.
    seen = []
    unreachable = []
    for port in sorted(int(p) for p in ports):
        member = _fleet_collect_member(port)
        if not member["reachable"]:
            unreachable.append({"port": port, "reason": member.get("error")})
            continue
        seen.append({"port": port, "identity": member["identity"],
                     "name": member.get("name"),
                     "program": member.get("program"),
                     "answer": _fleet_ask(port, kind, target)})

    return _core_fleet_merge(seen, kind, target, unreachable)


def _fleet_ports(text) -> list:
    if isinstance(text, (list, tuple)):
        return [int(value) for value in text]
    ports = []
    for piece in str(text or "").replace(";", ",").split(","):
        piece = piece.strip()
        if piece:
            ports.append(int(piece))
    return ports


@mcp.tool()
@text_output
def fleet_query(kind: str, ports: str, target: str | None = None) -> dict:
    """Ask one question of several instances and merge by file

    A port that does not answer is reported, never dropped; two ports serving
    the same program are one row (merged on the program's identity, not on the
    port). An import/string absence is only claimed from a complete listing.

    Args:
        kind: overview | has_function | has_import | has_string | xrefs_to
        ports: The instances to ask, comma-separated (e.g. "8192,8193")
        target: The name, string or value the question is about (not used by
            overview)

    Returns:
        dict: One row per binary, with its ports, the answer and what failed
    """
    try:
        parsed = _fleet_ports(ports)
    except (TypeError, ValueError) as exc:
        return {"success": False,
                "error": {"code": "FLEET_BAD_PORTS", "message": str(exc)}}
    if not parsed:
        return {"success": False,
                "error": {"code": "FLEET_BAD_PORTS",
                          "message": "give at least one port, e.g. \"8192,8193\""}}
    if kind in ("has_function", "has_import", "has_string", "xrefs_to") and not target:
        return {"success": False,
                "error": {"code": "FLEET_MISSING_TARGET",
                          "message": f"'{kind}' needs a target"}}
    return _fleet_query(parsed, kind, target)


# ================= BSim discovery (R1) =================


@mcp.tool()
@text_output
def bsim_status(port: int | None = None, profile: str = "") -> dict:
    """Is a BSim signature query possible here, and against which database?

    Uses an approved worker profile or the configured local H2 database.
    Remote status reports configuration, not a successful connection test.
    Credentials are provisioned outside this tool and never accepted here.

    Args:
        port: Specific Ghidra instance port (optional)
        profile: Optional worker-owned BSim profile ID; never a connection URL

    Returns:
        dict: available, database, database_exists, ready and the reason
    """
    port = _get_instance_port(port)
    return simplify_response(safe_get(port, "bsim/status", params={"profile": profile} if profile else None))


@mcp.tool()
@text_output
def bsim_ingest(max_functions: int = 0, track_call_graph: bool = False,
                port: int | None = None, profile: str = "") -> dict:
    """Generate BSim signatures for this program and insert them into the database

    Ingests the open program into an approved worker profile or local H2.
    Only local H2 databases are created automatically; remote databases must
    already exist. A remote profile needs the ingest grant. Call-graph records
    are sorted before insertion; recording the graph remains optional.

    Re-ingesting a program that is already there is not an error: the answer says
    `already_present` and inserted 0, because the goal — the program is in the
    database — is already true.

    Args:
        max_functions: How many functions to scan at most (0 = all, default 0)
        track_call_graph: Record the call graph in the database (default False)
        port: Specific Ghidra instance port (optional)
        profile: Optional worker-owned BSim profile ID; never credentials or a URL

    Returns:
        dict: discovered/scanned/described/inserted counts, whether the database
              was created, and the reason when nothing was inserted
    """
    port = _get_instance_port(port)
    params = {}
    if profile:
        params["profile"] = profile
    if max_functions:
        params["max_functions"] = int(max_functions)
    params["track_call_graph"] = "true" if track_call_graph else "false"
    return simplify_response(safe_post(port, "bsim/ingest", {}, params=params))








class _BSimQueryMetadata(FuncMetadata):
    """Keep exact metadata and JSON text intact until query validation.

    FastMCP otherwise JSON-decodes string arguments first, losing duplicate
    category keys and changing executable names such as "null" into None.
    Ordinary argument-model validation still checks the declared types.
    """

    def pre_parse_json(self, data: dict[str, Any]) -> dict[str, Any]:
        return data


def _bsim_filter_params(executable, architecture, compiler, categories):
    """Validate exact filters before HTTP, including duplicate JSON keys."""
    params = {}
    for key, value in (("executable", executable), ("architecture", architecture),
                       ("compiler", compiler)):
        if value is not None:
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{key} must be a nonblank exact metadata string")
            params[key] = value
    if categories is not None:
        if not isinstance(categories, str):
            raise ValueError("categories must be JSON text")

        def unique_categories(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError(f"duplicate category name: {key}")
                result[key] = value
            return result

        parsed = json.loads(categories, object_pairs_hook=unique_categories)
        if not isinstance(parsed, dict) or any(
                not key.strip() or not isinstance(value, str) or not value.strip()
                for key, value in parsed.items()):
            raise ValueError("categories must be an object of nonempty string names and values")
        params["categories"] = json.dumps(parsed, ensure_ascii=False)
    return params


@mcp.tool()
@text_output
def bsim_query(address: str = "", name: str = "", min_similarity: float = 0.0,
               min_significance: float = 0.0, max_matches: int = 0,
               port: int | None = None, profile: str = "", executable: str | None = None,
               architecture: str | None = None, compiler: str | None = None,
               categories: str | None = None) -> dict:
    """Which stored functions look like this one, according to BSim signatures

    Asks the signature database which of its functions are similar to one
    function of the open program, and returns BSim's own similarity and
    significance for each match. Give exactly one of `address` or `name`.

    A match is a **lead, not an identification**: similarity 1.0 means the bytes
    of the two functions' vectors are the same, not that they are the same
    source. The corpus is the selected worker profile or configured local H2.

    Metadata filters are exact native BSim values combined with AND, applied
    before the match limit. Omit unused filters; explicitly empty strings and
    unknown or unsupported predicates are rejected.

    Args:
        address: The function address to ask about
        name: The function name to ask about (when no address is given)
        min_similarity: Similarity floor, 0..1 (0 = BSim's default 0.7)
        min_significance: Significance floor (0 = no floor)
        max_matches: How many matches to return (0 = default 10, cap 200)
        port: Specific Ghidra instance port (optional)
        profile: Optional worker-owned BSim profile ID with the query grant
        executable: Exact executable metadata value (optional; AND with other filters)
        architecture: Exact architecture metadata value (optional)
        compiler: Exact compiler metadata value (optional)
        categories: JSON text object of unique nonempty category names to nonempty
            string values, e.g. {"Library":"libc","Version":"1.0"}; all AND

    Returns:
        dict: the function asked about, the thresholds used, and the matches
              with similarity, significance, function, address and executable
    """
    try:
        params = _bsim_filter_params(executable, architecture, compiler, categories)
    except ValueError as exc:
        return {"success": False, "error": {"code": "BSIM_FILTER_INVALID",
                "message": str(exc)}}
    port = _get_instance_port(port)
    if profile:
        params["profile"] = profile
    if address:
        params["address"] = address
    if name:
        params["name"] = name
    if min_similarity:
        params["min_similarity"] = min_similarity
    if min_significance:
        params["min_significance"] = min_significance
    if max_matches:
        params["max_matches"] = int(max_matches)
    return simplify_response(safe_get(port, "bsim/query", params=params or None))


_bsim_query_tool = mcp._tool_manager._tools["bsim_query"]
_bsim_query_tool.fn_metadata = _BSimQueryMetadata(
    arg_model=_bsim_query_tool.fn_metadata.arg_model)


def _bsim_multi_params(max_matches, min_similarity, min_significance,
                       expected_modification, expected_program, executable, architecture, compiler, categories):
    if type(max_matches) is not int or not 1 <= max_matches <= 10:
        raise ValueError("max_matches must be an integer in 1..10")
    if (not math.isfinite(min_similarity) or not 0 <= min_similarity <= 1
            or not math.isfinite(min_significance) or min_significance < 0):
        raise ValueError("similarity must be in 0..1 and significance finite and nonnegative")
    if expected_modification is not None and type(expected_modification) is not int:
        raise ValueError("expected_modification must be an integer")
    if expected_program is not None and (not isinstance(expected_program, str) or not expected_program.strip()):
        raise ValueError("expected_program must be a nonblank opaque program ID")
    params = _bsim_filter_params(executable, architecture, compiler, categories)
    params.update(max_matches=max_matches, min_similarity=min_similarity,
                  min_significance=min_significance)
    if expected_modification is not None:
        params["expected_modification"] = expected_modification
    if expected_program is not None:
        params["expected_program"] = expected_program
    return params


@mcp.tool()
@text_output
def bsim_overview(offset: int = 0, max_functions: int = 50, max_matches: int = 1,
                  min_similarity: float = 0.7, min_significance: float = 0.0,
                  expected_modification: int | None = None, expected_program: str | None = None,
                  port: int | None = None,
                  profile: str = "", executable: str | None = None,
                  architecture: str | None = None, compiler: str | None = None,
                  categories: str | None = None) -> dict:
    """Search an address-ordered page of source functions; rank only within that page.

    Bounded candidates include existing selected-match IDs, never automatic apply.
    Follow next_offset with source_program_id as expected_program and
    source_modification as expected_modification to avoid mixing instances/states.
    Skips, failures and truncation are explicitly incomplete.
    Metadata predicates are exact AND filters applied before the candidate limit.

    Args:
        offset: Address-ordered source page offset, nonnegative.
        max_functions: Source entries in this page, 1..100; includes skips.
        max_matches: Candidates per source, 1..10; product with page size <=200.
        min_similarity: Similarity floor, 0..1.
        min_significance: Nonnegative significance floor.
        expected_modification: Source stamp from the preceding page, if any.
        expected_program: Opaque source_program_id from the preceding page, if any.
        port: Target Ghidra instance port.
        profile: Worker-owned BSim query profile ID.
        executable: Exact executable metadata string, or null to omit.
        architecture: Exact architecture metadata string, or null to omit.
        compiler: Exact compiler metadata string, or null to omit.
        categories: JSON text object of unique nonblank category names and string values.

    Returns:
        dict: Page-local ranked candidates, source errors/skips, scope and next offset.
    """
    try:
        if type(offset) is not int or offset < 0:
            raise ValueError("offset must be a nonnegative integer")
        if type(max_functions) is not int or not 1 <= max_functions <= 100:
            raise ValueError("max_functions must be an integer in 1..100")
        params = _bsim_multi_params(max_matches, min_similarity, min_significance,
            expected_modification, expected_program, executable, architecture, compiler, categories)
        if max_functions * max_matches > 200:
            raise ValueError("max_functions * max_matches must not exceed 200")
    except (TypeError, ValueError) as exc:
        return {"success": False, "error": {"code": "BSIM_BATCH_INVALID", "message": str(exc)}}
    params.update(offset=offset, max_functions=max_functions)
    if profile:
        params["profile"] = profile
    return simplify_response(safe_get(_get_instance_port(port), "bsim/overview", params=params))


@mcp.tool()
@text_output
def bsim_batch_query(addresses: str, max_matches: int = 3,
                     min_similarity: float = 0.7, min_significance: float = 0.0,
                     expected_modification: int | None = None, expected_program: str | None = None,
                     port: int | None = None,
                     profile: str = "", executable: str | None = None,
                     architecture: str | None = None, compiler: str | None = None,
                     categories: str | None = None) -> dict:
    """Search an explicit bounded set of exact function-entry addresses.

    Missing entries are per-source errors, never no-match claims. Candidates use
    the existing compare/prepare/apply IDs; this operation never applies changes.
    Qualified address spaces are accepted and preserved. Duplicate resolved
    functions are rejected by the worker, including alternate address spellings.

    Args:
        addresses: JSON text array of 1..100 unique nonblank exact entry addresses;
            maximum 16384 characters, e.g. ["ram:00401000","overlay:00401000"].
        max_matches: Candidates per source, 1..10; address count * limit <=200.
        min_similarity: Similarity floor, 0..1.
        min_significance: Nonnegative significance floor.
        expected_modification: Source stamp to validate, if any.
        expected_program: Opaque source_program_id to validate the exact instance, if any.
        port: Target Ghidra instance port.
        profile: Worker-owned BSim query profile ID.
        executable: Exact executable metadata string, or null to omit.
        architecture: Exact architecture metadata string, or null to omit.
        compiler: Exact compiler metadata string, or null to omit.
        categories: JSON text object of unique nonblank category names and string values.

    Returns:
        dict: Per-source selected candidates, explicit errors and bounded completeness.
    """
    try:
        if not isinstance(addresses, str) or len(addresses) > 16384:
            raise ValueError("addresses must be JSON text of at most 16384 characters")
        entries = json.loads(addresses)
        if not isinstance(entries, list) or not 1 <= len(entries) <= 100:
            raise ValueError("addresses must be an array with 1..100 entries")
        if any(not isinstance(entry, str) or not re.fullmatch(
                r"(?:[^\s]+:)?(?:0[xX])?[0-9a-fA-F]+", entry) for entry in entries):
            raise ValueError("addresses must contain nonblank exact hexadecimal entry addresses")
        if len(set(entries)) != len(entries):
            raise ValueError("addresses must be unique")
        params = _bsim_multi_params(max_matches, min_similarity, min_significance,
            expected_modification, expected_program, executable, architecture, compiler, categories)
        if len(entries) * max_matches > 200:
            raise ValueError("address count * max_matches must not exceed 200")
    except (TypeError, ValueError, RecursionError) as exc:
        return {"success": False, "error": {"code": "BSIM_BATCH_INVALID", "message": str(exc)}}
    params["addresses"] = addresses
    if profile:
        params["profile"] = profile
    return simplify_response(safe_get(_get_instance_port(port), "bsim/batch-query", params=params))


for _bsim_tool_name in ("bsim_overview", "bsim_batch_query"):
    _bsim_tool = mcp._tool_manager._tools[_bsim_tool_name]
    _bsim_tool.fn_metadata = _BSimQueryMetadata(arg_model=_bsim_tool.fn_metadata.arg_model)


@mcp.tool()
@text_output
def bsim_compare_match(match_id: str, reference_profile: str, reference_port: int,
                       profile: str = "", max_code_lines: int = 1000,
                       port: int | None = None) -> dict:
    """Compare an exact BSim match with a verified read-only repository reference.

    Select a match_id from bsim_query, bsim_overview or bsim_batch_query on the target worker. The reference worker
    uses its own approved Ghidra Server profile and keeps its current program.
    Returns address-paired native instruction alignment, a textual C diff,
    structured signature/type differences and an exact change preview. Nothing
    is renamed, imported, saved or checked out. Instruction capture is capped at
    1000 rows; missing decoding/truncation is incomplete. Listing sequence
    alignment is not CodeDiffPlugin or proof of equivalent behavior.

    Args:
        match_id: Exact opaque candidate ID returned by a BSim query on this target worker.
        reference_profile: Approved repository profile on the reference worker.
        reference_port: Reference worker HTTP port on the configured host.
        profile: BSim profile that produced the selected match, if configured.
        max_code_lines: Maximum decompiled lines per function, 1..10000.
        port: Target Ghidra instance port.

    Returns:
        dict: Identity-bound code/signature/type comparison and unapplied preview.
    """
    if (type(reference_port) is not int or not 1 <= reference_port <= 65535
            or type(max_code_lines) is not int or not 1 <= max_code_lines <= 10000
            or not reference_profile):
        return {"success": False, "error": {"code": "BSIM_COMPARISON_INVALID",
            "message": "Select a repository profile, valid reference port and line limit."}}
    port = _get_instance_port(port)
    reference_port = _get_instance_port(reference_port)
    if urlparse(get_instance_url(port)).hostname != urlparse(get_instance_url(reference_port)).hostname:
        return {"success": False, "error": {"code": "BSIM_COMPARISON_INVALID",
            "message": "Target and reference workers must use the same HTTP host."}}
    endpoint = f"bsim/matches/{quote(match_id, safe='')}"
    params = {"profile": profile} if profile else {}
    source = safe_get(port, endpoint, {**params, "max_code_lines": max_code_lines})
    if not source.get("success"):
        return source
    payload = source.get("result", {})
    selection = payload.get("selection", {})
    match = selection.get("match", {})
    if not match.get("reference_available"):
        return {"success": False, "error": {"code": "BSIM_REFERENCE_UNAVAILABLE",
            "message": "The selected match has no usable repository reference."}}
    reference = safe_get(reference_port, "repositories/inspect-match", {
        "profile": reference_profile, "match_id": match_id,
        "repository_url": match.get("repository_url"),
        "executable_md5": match.get("executable_md5"),
        "address": match.get("address"), "function": match.get("function"),
        "max_code_lines": max_code_lines})
    if not reference.get("success"):
        return reference
    validation = safe_get(port, endpoint + "/validate", params)
    if not validation.get("success"):
        return validation
    if validation.get("result", {}).get("valid") is not True:
        return {"success": False, "error": {"code": "BSIM_MATCH_STALE",
            "message": "The source selection is no longer valid."}}
    try:
        result = _core_bsim_compare_match(selection, payload.get("target", {}),
                                           reference.get("result", {}))
    except _CoreBSimComparisonError as exc:
        return {"success": False, "error": {"code": exc.code, "message": str(exc)}}
    result["reference_port"] = reference_port
    return simplify_response({**source, "result": result})


@mcp.tool()
@text_output
def bsim_prepare_apply(match_id: str, reference_profile: str, reference_port: int,
                       profile: str = "", port: int | None = None) -> dict:
    """Preview an exact selected BSim match's native signature and types.

    Use a match_id from a BSim query/overview/batch, never an inferred best match. The reference
    worker exports readonly native evidence through its approved profile; the
    target checks selected identity, unchanged source, ABI and type conflicts.
    No names, signatures or types change here. Review every proposal and then
    explicitly call bsim_apply_match with the returned opaque apply_token.
    No comments, binary code, local variables, checkout or save are transferred.

    Args:
        match_id: Exact opaque selected row ID from this target worker.
        reference_profile: Approved repository profile on the reference worker.
        reference_port: Reference worker HTTP port on the configured host.
        profile: BSim profile that produced the selected match.
        port: Target worker HTTP port.

    Returns:
        dict: Complete native before/after/type preview and opaque apply token.
    """
    if (type(reference_port) is not int or not 1 <= reference_port <= 65535
            or not reference_profile):
        return {"success": False, "error": {"code": "BSIM_APPLY_INVALID",
            "message": "Select a repository profile and valid reference port."}}
    # Register both workers before safe_get: unknown-port URL lookup holds a lock.
    port = _get_instance_port(port)
    reference_port = _get_instance_port(reference_port)
    if urlparse(get_instance_url(port)).hostname != urlparse(get_instance_url(reference_port)).hostname:
        return {"success": False, "error": {"code": "BSIM_APPLY_INVALID",
            "message": "Target and reference workers must use the same HTTP host."}}
    endpoint = f"bsim/matches/{quote(match_id, safe='')}"
    params = {"profile": profile} if profile else {}
    source = safe_get(port, endpoint + "/selection", params)
    if not source.get("success"):
        return source
    match = source.get("result", {}).get("selection", {}).get("match", {})
    if not match.get("reference_available"):
        return {"success": False, "error": {"code": "BSIM_REFERENCE_UNAVAILABLE",
            "message": "The selected match has no usable repository reference."}}
    reference = safe_get(reference_port, "repositories/export-match", {
        "profile": reference_profile, "match_id": match_id,
        "repository_url": match.get("repository_url"),
        "executable_md5": match.get("executable_md5"),
        "address": match.get("address"), "function": match.get("function"),
        "version": -1})
    if not reference.get("success"):
        return reference
    return simplify_response(safe_post(port, endpoint + "/prepare-apply",
        {"reference": reference["result"]}, params=params))


@mcp.tool()
@text_output
def bsim_apply_match(match_id: str, apply_token: str, profile: str = "",
                     port: int | None = None) -> dict:
    """Explicitly apply only a reviewed native prepare-apply token.

    Applies the exact prepared name/namespace, signature and referenced types in
    one guarded native transaction. No new BSim query or best-match choice occurs.
    The target must still be unchanged and writable. Unknown, stale or replayed
    tokens fail safely; prepare and inspect a fresh preview instead.
    Does not copy comments, edit code/local variables, checkout, save or check in.

    Args:
        match_id: Exact selected row used by bsim_prepare_apply.
        apply_token: Opaque token from the reviewed preparation on this worker.
        profile: Same BSim profile used for preparation.
        port: Same target worker HTTP port used for preparation.

    Returns:
        dict: Native applied confirmation and concrete annotation/type summary.
    """
    if not isinstance(apply_token, str) or not apply_token.strip():
        return {"success": False, "error": {"code": "BSIM_APPLY_INVALID",
            "message": "Supply the token from a fresh prepare-apply preview."}}
    port = _get_instance_port(port)
    return simplify_response(safe_post(port,
        f"bsim/matches/{quote(match_id, safe='')}/apply",
        {"apply_token": apply_token}, params={"profile": profile} if profile else {}))



@mcp.tool()
@text_output
def bsim_apply_names(address: str = "", name: str = "", min_similarity: float = 0.0,
                     dry_run: bool = True, port: int | None = None,
                     profile: str = "") -> dict:
    """Name a function after the stored function it most resembles

    Queries the signature database for this function's best match and renames it
    to the matched name — **only when asked**: `dry_run` is true by default, so
    the call reports what it would do and changes nothing. The answer always
    carries the match's similarity and significance, because a signature match is
    a heuristic and the rename has to be judgeable (and undoable in Ghidra).

    Nothing is applied below `min_similarity` (default 0.8), and a function that
    already carries the matched name is reported instead of rewritten.

    Args:
        address: The function address to name
        name: The function name to look up (when no address is given)
        min_similarity: The floor for applying (0 = default 0.8)
        dry_run: Report the change without making it (default True)
        port: Specific Ghidra instance port (optional)
        profile: Optional worker-owned BSim profile ID with the query grant

    Returns:
        dict: from/to, whether the rename was applied (or would be), the match
              with its similarity, and the reason when nothing was applied
    """
    port = _get_instance_port(port)
    params = {"dry_run": "false" if not dry_run else "true"}
    if profile:
        params["profile"] = profile
    if address:
        params["address"] = address
    if name:
        params["name"] = name
    if min_similarity:
        params["min_similarity"] = min_similarity
    return simplify_response(
        safe_post(port, "bsim/apply-names", {}, params=params))



@mcp.tool()
@text_output
def bsim_diff_versions(other_executable: str, max_functions: int = 0,
                       min_similarity: float = 0.0,
                       port: int | None = None, profile: str = "") -> dict:
    """What changed between two versions, paired by BSim signature

    The complement of `analysis_diff`: that one compares by address and name,
    this one **pairs by shape**, so a function that moved address — or lost its
    name in the rebuild — is reported as the same function relocated instead of
    as one removal plus one addition. Both versions must have been ingested into
    the configured database first.

    One BSim query runs per function, measured at about 0.2-0.8 s each, so the
    walk is bounded by `max_functions` and the answer says how many functions
    were not compared. A function with no pair is listed, never dropped: a thunk
    that was never ingested appears as `not_found`, and a function without a body
    as `no_signature`.

    Args:
        other_executable: The executable name the database recorded for the other
            version (the file name, e.g. `app-1.2.exe`)
        max_functions: How many functions of this program to compare (0 = 25,
            cap 500)
        min_similarity: The floor for calling two functions a pair (0 = 0.8)
        port: Specific Ghidra instance port (optional)
        profile: Optional worker-owned BSim profile ID with the query grant

    Returns:
        dict: one row per function compared with its class (`same`, `moved`,
              `not_found`, `no_signature`), the counts, and the query failures
    """
    port = _get_instance_port(port)
    params = {"other_executable": other_executable}
    if profile:
        params["profile"] = profile
    if max_functions:
        params["max_functions"] = int(max_functions)
    if min_similarity:
        params["min_similarity"] = min_similarity
    return simplify_response(safe_get(port, "bsim/diff", params=params))


# ================= Credential-isolated remote connections =================


@mcp.tool()
@text_output
def connections_list(port: int | None = None) -> dict:
    """List approved worker profile IDs and permission grants, never credentials.

    Human operators provision profiles outside the agent session. This tool
    cannot create profiles, read secret storage, or change approved endpoints.

    Args:
        port: Specific Ghidra worker instance port (optional)

    Returns:
        dict: Profile IDs, kinds, backends, and allowed operations
    """
    port = _get_instance_port(port)
    return simplify_response(safe_get(port, "connections"))


@mcp.tool()
@text_output
def repositories_status(profile: str, port: int | None = None) -> dict:
    """Connect to a provisioned native Ghidra Server repository and report its state.

    This is not a remote Ghydra HTTP instance registration. The selected worker
    owns the endpoint, identity, credentials, and read/write policy.

    Args:
        profile: Worker-owned Ghidra repository profile ID
        port: Specific Ghidra worker instance port (optional)

    Returns:
        dict: Native repository connectivity, permissions, and checkout workspace state
    """
    port = _get_instance_port(port)
    return simplify_response(safe_get(port, "repositories", params={"profile": profile}))


@mcp.tool()
@text_output
def repositories_list_files(profile: str, path: str = "/", limit: int = 100,
                            port: int | None = None, offset: int = 0) -> dict:
    """List a native repository folder with an explicit truncation indicator.

    Args:
        profile: Worker-owned Ghidra repository profile ID with the read grant
        path: Absolute repository folder path
        limit: Maximum entries to return, 1..1000
        port: Specific Ghidra worker instance port (optional)
        offset: Nonnegative page offset; follow Next to enumerate the folder

    Returns:
        dict: Folder entries, versions, checkout state, and whether the list is truncated
    """
    port = _get_instance_port(port)
    return simplify_response(safe_get(port, "repositories/files",
        params={"profile": profile, "path": path, "offset": offset, "limit": limit}))


@mcp.tool()
@text_output
def repositories_open(profile: str, path: str, version: int = -1,
                      port: int | None = None) -> dict:
    """Activate a repository program without discarding the active program's changes.

    Opens read-only unless an explicit native checkout and profile grants permit
    editing. Opening or saving is not a repository check-in.

    Args:
        profile: Worker-owned Ghidra repository profile ID with the read grant
        path: Absolute repository program path
        version: Native version number, or -1 for the latest version
        port: Specific Ghidra worker instance port (optional)

    Returns:
        dict: Opened program, version, and native checkout/editability state
    """
    port = _get_instance_port(port)
    return simplify_response(safe_post(port, "repositories/open",
        data={"profile": profile, "path": path, "version": version}))


@mcp.tool()
@text_output
def repositories_checkout(profile: str, path: str, exclusive: bool = False,
                          port: int | None = None) -> dict:
    """Check out a native repository program; never force or replace a checkout.

    Args:
        profile: Worker-owned Ghidra repository profile ID with the checkout grant
        path: Absolute repository program path
        exclusive: Request an exclusive checkout, required for safe API check-in
        port: Specific Ghidra worker instance port (optional)

    Returns:
        dict: Native checkout state and whether a checkout was created
    """
    port = _get_instance_port(port)
    return simplify_response(safe_post(port, "repositories/checkout",
        data={"profile": profile, "path": path, "exclusive": exclusive}))


@mcp.tool()
@text_output
def repositories_checkin(profile: str, path: str, comment: str,
                        keep_checked_out: bool = False,
                        port: int | None = None) -> dict:
    """Publish saved changes from an exclusive native checkout without an automatic merge.

    An open program must keep its checkout. Save unsaved changes first; version
    conflicts are returned instead of silently merging or discarding work.

    Args:
        profile: Worker-owned Ghidra repository profile ID with the checkin grant
        path: Absolute repository program path
        comment: Explicit version comment, never a credential
        keep_checked_out: Keep the checkout after publishing
        port: Specific Ghidra worker instance port (optional)

    Returns:
        dict: Published native version and remaining checkout state
    """
    port = _get_instance_port(port)
    return simplify_response(safe_post(port, "repositories/checkin",
        data={"profile": profile, "path": path, "comment": comment,
              "keep_checked_out": keep_checked_out}))



_TOOL_GROUPS = {
    "core": {"programs", "program", "project", "projects", "instances", "ui",
             "doctor", "connections", "repositories", "search",
             "evidence", "session", "tasks", "tools", "mission", "cache"},
    "functions": {"functions", "analysis", "inspect", "variables", "memory",
                  "bsim", "batch"},
    "data": {"data", "xrefs", "scalars", "comments", "segments"},
    "types": {"structs", "datatypes", "classes", "raw", "symbols",
              "namespaces"},
    "scripts": {"scripts"},
    "headless": {"headless"},
    "kuna": {"kuna"},
    "x64dbg": {"x64dbg"},
    "ida": {"ida"},
    "frida": {"frida"},
    "emu": {"emu"},
    "runbook": {"runbook"},
    "fleet": {"fleet"},
}

_META_NAMESPACE = "tools"
_tool_stash: Dict[str, Dict[str, object]] = {}
_loaded_groups: set[str] = set(_TOOL_GROUPS)


def _tool_namespace(tool_name: str) -> str:
    return tool_name.split("_", 1)[0]


def _tool_group(tool_name: str) -> str:
    """The group a tool belongs to; an unknown namespace is always loaded."""
    namespace = _tool_namespace(tool_name)
    for group, namespaces in _TOOL_GROUPS.items():
        if namespace in namespaces:
            return group
    return "core"


def _tool_catalog() -> Dict[str, dict]:
    """The FULL catalogue, including tools a profile has hidden."""
    catalog = {}
    manager = getattr(mcp, "_tool_manager", None)
    live = getattr(manager, "_tools", {}) if manager else {}
    for name, tool in live.items():
        catalog[name] = _catalog_entry(name, tool)
    for tools in _tool_stash.values():
        for name, tool in tools.items():
            catalog.setdefault(name, _catalog_entry(name, tool))
    return catalog


def _catalog_entry(name: str, tool) -> dict:
    description = str(getattr(tool, "description", "") or "")
    summary = description.strip().splitlines()[0] if description.strip() else ""
    return {
        "name": name,
        "namespace": _tool_namespace(name),
        "group": _tool_group(name),
        "summary": summary[:160],
    }


def _tool_loaded(name: str) -> bool:
    manager = getattr(mcp, "_tool_manager", None)
    return name in getattr(manager, "_tools", {}) if manager else False


def apply_tool_groups(spec: str | None = None) -> dict:
    """Load only the named groups (comma-separated), or all of them.

    Called at startup from GHYDRA_TOOL_GROUPS and at runtime from
    tools_load_group/tools_unload_group. The tools_* meta-tools are never
    removed, and the full catalogue stays searchable: a hidden tool can be
    found with tools_search and loaded with tools_load_group.
    """
    global _loaded_groups
    requested = [part.strip().lower() for part in (spec or "").split(",")
                 if part.strip()]
    unknown = [group for group in requested if group not in _TOOL_GROUPS]
    if unknown:
        return {"success": False,
                "error": {"code": "TOOL_GROUP_UNKNOWN",
                          "message": f"unknown group(s): {', '.join(unknown)}",
                          "known": sorted(_TOOL_GROUPS)}}
    target = set(requested) if requested else set(_TOOL_GROUPS)
    target.add("core")  # the basics are always available
    manager = getattr(mcp, "_tool_manager", None)
    if manager is None:
        return {"success": False,
                "error": {"code": "TOOL_GROUP_UNAVAILABLE",
                          "message": "this bridge has no tool manager"}}

    loaded_now = set()
    for name, tool in list(manager._tools.items()):
        group = _tool_group(name)
        if group in target:
            loaded_now.add(name)
            continue
        if _tool_namespace(name) == _META_NAMESPACE:
            loaded_now.add(name)  # the meta-tools are the way back
            continue
        _tool_stash.setdefault(group, {})[name] = tool
        manager._tools.pop(name, None)

    _loaded_groups = target
    return {"success": True,
            "result": {"groups": sorted(_loaded_groups),
                       "loaded": len(loaded_now),
                       "loaded_tools": sorted(loaded_now)[:200]}}


@mcp.tool()
@text_output
def tools_groups() -> dict:
    """List the tool groups, their sizes and whether they are loaded

    The bridge groups its tools by workflow so a session can keep only the
    namespaces its work needs. `core` is always loaded; the rest are opt-in
    with GHYDRA_TOOL_GROUPS or tools_load_group.

    Returns:
        dict: Every group with its tool count and loaded state
    """
    catalog = _tool_catalog()
    counts: Dict[str, int] = {}
    for entry in catalog.values():
        counts[entry["group"]] = counts.get(entry["group"], 0) + 1
    groups = []
    for group in sorted(_TOOL_GROUPS):
        groups.append({
            "group": group,
            "tools": counts.get(group, 0),
            "loaded": group in _loaded_groups,
            "namespaces": sorted(_TOOL_GROUPS[group]),
        })
    return {"success": True,
            "result": {"count": len(groups), "groups": groups,
                       "visible_tools": len(getattr(
                           getattr(mcp, "_tool_manager", None), "_tools", {})),
                       "total_tools": len(catalog)}}


@mcp.tool()
@text_output
def tools_search(query: str, limit: int = 20) -> dict:
    """Search every tool, including those a loaded profile hides

    Matches the query against tool names, their one-line summaries and their
    namespaces — so an agent that needs a capability can find the tool and
    the group to load, instead of carrying the whole list in context. A tool
    whose name holds the query is offered before one whose summary does.

    Args:
        query: What to look for (e.g. "decompile", "struct", "x64dbg")
        limit: Maximum matches to return (default: 20)

    Returns:
        dict: The matching tools with name, group, namespace, summary and
              whether each one is currently loaded
    """
    needle = (query or "").lower()
    # A tool whose NAME holds the query is a better answer than one whose
    # prose happens to hold it, so the names come first and the summaries
    # fill the rest of the window. Both keep their alphabetical order, and
    # the set of tools that match does not change - only the order they are
    # offered in, which is what decides who is left out when the limit bites.
    named = []
    described = []
    for name, entry in sorted(_tool_catalog().items()):
        haystack = f"{name} {entry['summary']} {entry['namespace']} " \
                   f"{entry['group']}".lower()
        if needle not in haystack:
            continue
        match = {**entry, "loaded": _tool_loaded(name)}
        if needle in name.lower():
            named.append(match)
        else:
            described.append(match)
    matches = (named + described)[:limit]
    return {"success": True,
            "result": {"query": query, "count": len(matches),
                       "matches": matches}}


@mcp.tool()
@text_output
def tools_load_group(group: str) -> dict:
    """Load one tool group into this session

    The tools come back into the server's list; MCP clients that cache the
    tool list should re-read it (most read it on demand). For a guaranteed
    profile, restart the bridge with GHYDRA_TOOL_GROUPS.

    Args:
        group: The group to load (see tools_groups)

    Returns:
        dict: The groups now loaded and how many tools they hold
    """
    if group not in _TOOL_GROUPS:
        return {"success": False,
                "error": {"code": "TOOL_GROUP_UNKNOWN",
                          "message": f"unknown group '{group}'",
                          "known": sorted(_TOOL_GROUPS)}}
    stashed = _tool_stash.pop(group, {})
    manager = getattr(mcp, "_tool_manager", None)
    if manager is None:
        return {"success": False,
                "error": {"code": "TOOL_GROUP_UNAVAILABLE",
                          "message": "this bridge has no tool manager"}}
    for name, tool in stashed.items():
        manager._tools[name] = tool
    _loaded_groups.add(group)
    return {"success": True,
            "result": {"group": group, "restored": len(stashed),
                       "groups": sorted(_loaded_groups),
                       "note": "re-read the tool list to see them; a restart "
                               "with GHYDRA_TOOL_GROUPS gives a guaranteed "
                               "profile"}}


@mcp.tool()
@text_output
def tools_unload_group(group: str) -> dict:
    """Remove one tool group from this session, keeping the meta-tools

    Args:
        group: The group to unload

    Returns:
        dict: The groups now loaded and how many tools were removed
    """
    if group not in _TOOL_GROUPS:
        return {"success": False,
                "error": {"code": "TOOL_GROUP_UNKNOWN",
                          "message": f"unknown group '{group}'",
                          "known": sorted(_TOOL_GROUPS)}}
    if group == "core":
        return {"success": False,
                "error": {"code": "TOOL_GROUP_CORE",
                          "message": "the core group cannot be unloaded"}}
    manager = getattr(mcp, "_tool_manager", None)
    if manager is None:
        return {"success": False,
                "error": {"code": "TOOL_GROUP_UNAVAILABLE",
                          "message": "this bridge has no tool manager"}}
    removed = 0
    for name, tool in list(manager._tools.items()):
        if _tool_group(name) == group and _tool_namespace(name) != _META_NAMESPACE:
            _tool_stash.setdefault(group, {})[name] = manager._tools.pop(name)
            removed += 1
    _loaded_groups.discard(group)
    return {"success": True,
            "result": {"group": group, "removed": removed,
                       "groups": sorted(_loaded_groups)}}


# ================= Local telemetry (I14) =================
# What this bridge actually did, recorded on this machine only. Nothing is
# ever sent anywhere: the file is ~/.ghydra/telemetry.jsonl (or under
# GHYDRA_STATE_DIR), one JSON object per call, capped at ~1 MB. Disabled with
# GHYDRA_TELEMETRY=0. The recorder must never break a tool call, so every
# failure in it is swallowed.
#: Both defined once, in the generated core (I1).
_TELEMETRY_MAX_BYTES = _CORE_TELEMETRY_MAX_BYTES
_TELEMETRY_KEEP_LINES = _CORE_TELEMETRY_KEEP_LINES


def _telemetry_path() -> str:
    return os.path.join(_headless_state_dir(), "telemetry.jsonl")


def _telemetry_enabled() -> bool:
    return os.environ.get("GHYDRA_TELEMETRY", "1").strip().lower() not in (
        "0", "false", "off", "no")


def _telemetry_trim(path: str) -> None:
    """Keep the log bounded by dropping the oldest lines."""
    try:
        if os.path.getsize(path) <= _TELEMETRY_MAX_BYTES:
            return
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()[-_TELEMETRY_KEEP_LINES:]
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError:
        pass


def _telemetry_record(tool: str, ok: bool, code: str | None,
                      duration_ms: float, tokens: int) -> None:
    if not _telemetry_enabled():
        return
    try:
        path = _telemetry_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        entry = {"ts": round(time.time(), 3), "tool": tool, "ok": bool(ok),
                 "code": code, "ms": round(float(duration_ms), 1),
                 "tokens": int(tokens)}
        _telemetry_trim(path)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass  # telemetry must never break a tool call


def _telemetry_safely(tool: str, started: float, response, text) -> None:
    """Record one call from the RAW response, without ever raising.

    The envelope decides success, not the rendered text: with
    GHYDRA_MCP_OUTPUT=json an error is a string starting with "{" and a
    prefix check would count every failure as a success.
    """
    try:
        failed = False
        code = None
        if isinstance(response, dict):
            failed = response.get("success") is False
            error = response.get("error")
            if failed and isinstance(error, dict):
                code = error.get("code")
        elif isinstance(response, str):
            failed = response.startswith("Error")
        _telemetry_record(
            tool, not failed, code,
            (time.perf_counter() - started) * 1000.0,
            max(1, len(text) // 4) if isinstance(text, str) else 0)
    except Exception:
        pass


def _telemetry_read(max_entries: int = 5000) -> list:
    try:
        with open(_telemetry_path(), encoding="utf-8") as handle:
            lines = handle.read().splitlines()[-max_entries:]
    except OSError:
        return []
    entries = []
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("tool"):
            entries.append(entry)
    return entries


def _telemetry_recommendations(entries: list) -> list:
    """Delegates to the generated core (I1)."""
    return _core_telemetry_recommendations(entries)


@mcp.tool()
@text_output
def telemetry_summary(days: int = 7) -> dict:
    """Summarize what this bridge has actually done, from the local log

    The log is local only (never sent anywhere): one JSON object per tool
    call under ~/.ghydra/telemetry.jsonl, capped at about 1 MB and trimmed
    oldest first. A record holds the tool name, a timestamp, whether the call
    failed, its error code, the duration and an estimate of the answer's size —
    never the arguments, the results, a path, a symbol, an address or any
    binary content, and no identifier of any kind. Set GHYDRA_TELEMETRY=0 to
    stop recording; deleting the file erases what was recorded. This tool
    aggregates it — calls, failures, latency and estimated token volume per
    tool, the error codes seen — and names the composed tool when the log
    shows a pattern one of them replaces.

    Args:
        days: Only count entries from the last N days (default: 7)

    Returns:
        dict: totals, per-tool rows, error codes and recommendations
    """
    # The window and the aggregate are pure and generated from the core (I1);
    # reading the file and finding its path stay here.
    entries = _core_telemetry_recent(_telemetry_read(), days)
    return {"success": True,
            "result": _core_telemetry_summarize(entries, days,
                                               _telemetry_path())}


# ================= Startup =================

def main():
    register_instance(DEFAULT_GHIDRA_PORT,
                      f"http://{ghidra_host}:{DEFAULT_GHIDRA_PORT}")

    # Use quick discovery on startup
    _quick_scan(force=True)

    # Start background discovery thread
    discovery_thread = threading.Thread(
        target=periodic_discovery,
        daemon=True,
        name="GhydraMCP-Discovery"
    )
    discovery_thread.start()

    signal.signal(signal.SIGINT, handle_sigint)

    # Progressive tool discovery (I15): a profile keeps only the groups the
    # session asked for. Unset loads everything, which is the old behaviour.
    profile = os.environ.get("GHYDRA_TOOL_GROUPS", "").strip()
    if profile:
        applied = apply_tool_groups(profile)
        if applied.get("success"):
            print(f"GhydraMCP: tool profile loaded — "
                  f"{', '.join(applied['result']['groups'])} "
                  f"({applied['result']['loaded']} tools)",
                  file=sys.stderr, flush=True)
        else:
            print(f"GhydraMCP: ignored GHYDRA_TOOL_GROUPS '{profile}': "
                  f"{applied['error']['message']}", file=sys.stderr, flush=True)

    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
