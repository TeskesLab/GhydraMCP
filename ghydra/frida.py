"""Opt-in Frida dynamic instrumentation and process capture driver.

Connects to a local (or explicitly opted-in remote/USB) Frida server/agent via
the optional ``frida`` Python bindings, records scenario call traces and Stalker
coverage, compares two captures behaviorally, dumps runtime memory regions, and
correlates runtime RVAs back onto static Ghidra addresses and comments.

Disabled by default. Opt in with ``GHYDRA_FRIDA=1`` or
``{"frida": {"enabled": true}}`` in ``~/.ghydra/config.json``.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import math
import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import frida_trace as core_frida
from .utils.validators import truthy

ENV_ENABLED = "GHYDRA_FRIDA"
ENV_DEVICE = "GHYDRA_FRIDA_DEVICE"
ENV_ALLOW_REMOTE = "GHYDRA_FRIDA_ALLOW_REMOTE"
ENV_ALLOW_USB = "GHYDRA_FRIDA_ALLOW_USB"
ENV_ALLOW_CUSTOM_SCRIPT = "GHYDRA_FRIDA_ALLOW_CUSTOM_SCRIPT"

DEFAULT_DEVICE = "local"


class FridaError(Exception):
    """Typed failure inside the Frida dynamic instrumentation driver."""

    def __init__(self, message: str, code: str = "FRIDA_ERROR", details: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


def resolve_config(section: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve effective Frida settings with config-file precedence over env vars."""
    cfg = dict(section or {})
    if "enabled" in cfg and cfg["enabled"] is not None:
        enabled = truthy(cfg["enabled"])
    elif os.environ.get(ENV_ENABLED) is not None:
        enabled = truthy(os.environ.get(ENV_ENABLED))
    else:
        enabled = False

    device = str(cfg.get("device") or os.environ.get(ENV_DEVICE) or DEFAULT_DEVICE).strip() or DEFAULT_DEVICE
    allow_remote = (
        truthy(cfg["allow_remote"])
        if cfg.get("allow_remote") is not None
        else truthy(os.environ.get(ENV_ALLOW_REMOTE, ""))
    )
    allow_usb = (
        truthy(cfg["allow_usb"])
        if cfg.get("allow_usb") is not None
        else truthy(os.environ.get(ENV_ALLOW_USB, ""))
    )
    allow_custom_script = (
        truthy(cfg["allow_custom_script"])
        if cfg.get("allow_custom_script") is not None
        else truthy(os.environ.get(ENV_ALLOW_CUSTOM_SCRIPT, ""))
    )
    return {
        "enabled": enabled,
        "device": device,
        "allow_remote": allow_remote,
        "allow_usb": allow_usb,
        "allow_custom_script": allow_custom_script,
    }


def require_enabled(settings: Dict[str, Any]) -> None:
    """Raise ``FRIDA_DISABLED`` if Frida opt-in has not been granted."""
    if not settings.get("enabled"):
        raise FridaError(
            'Frida integration is disabled. Set GHYDRA_FRIDA=1 or {"frida": {"enabled": true}} in ~/.ghydra/config.json.',
            code="FRIDA_DISABLED",
        )


def check_frida_available() -> Dict[str, Any]:
    """Probe whether optional ``frida`` Python bindings are importable without raising."""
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


def _import_frida():
    try:
        return importlib.import_module("frida")
    except Exception as exc:  # noqa: BLE001
        raise FridaError(
            f"Frida Python bindings are not installed ({exc}); install with `pip install frida`.",
            code="FRIDA_MISSING",
        ) from exc


def state_root() -> Path:
    override = os.environ.get("GHYDRA_STATE_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override))
    return Path.home() / ".ghydra"


def captures_dir() -> Path:
    return state_root() / "frida" / "captures"


def dumps_dir() -> Path:
    return state_root() / "frida" / "dumps"


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, str(path))
    except BaseException:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _atomic_write_text(path: Path, text: str) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"))


def _safe_capture_path(capture_id: str) -> Path:
    clean_id = core_frida.validate_capture_id(capture_id)
    root = captures_dir()
    root.mkdir(parents=True, exist_ok=True)
    cand = root / f"{clean_id}.json"
    if os.path.islink(str(cand)):
        raise FridaError(f"Refusing symlink capture path {cand}.", code="FRIDA_ERROR")
    root_real = os.path.realpath(str(root))
    cand_real = os.path.realpath(str(cand))
    if not cand_real.startswith(root_real + os.sep):
        raise FridaError(f"Capture path {cand} escapes capture root.", code="FRIDA_ERROR")
    return cand


def _is_loopback_host(host: str) -> bool:
    h = str(host or "").strip().lower().strip("[]")
    return h in ("127.0.0.1", "localhost", "::1")


def get_device(settings: Dict[str, Any], *, device_override: str = "") -> tuple[Any, str]:
    """Validate and resolve the target Frida device respecting remote/USB guardrails."""
    require_enabled(settings)
    spec = str(device_override or settings.get("device") or DEFAULT_DEVICE).strip() or DEFAULT_DEVICE
    lowered = spec.lower()
    if lowered == "usb" and not settings.get("allow_usb"):
        raise FridaError(
            "Refusing USB Frida device without allow_usb=True (GHYDRA_FRIDA_ALLOW_USB=1).",
            code="FRIDA_REMOTE_REFUSED",
        )
    if ":" in spec and lowered not in ("local", "usb"):
        host_part = spec.rsplit(":", 1)[0].strip()
        if not _is_loopback_host(host_part) and not settings.get("allow_remote"):
            raise FridaError(
                f"Refusing remote Frida device {spec!r} without allow_remote=True (GHYDRA_FRIDA_ALLOW_REMOTE=1).",
                code="FRIDA_REMOTE_REFUSED",
            )
    elif lowered not in ("local", "usb") and not lowered.startswith("socket:"):
        if not settings.get("allow_remote"):
            raise FridaError(
                f"Refusing non-local Frida device {spec!r} without allow_remote=True.",
                code="FRIDA_REMOTE_REFUSED",
            )

    frida_mod = _import_frida()
    try:
        if lowered == "local":
            return frida_mod.get_local_device(), spec
        if lowered == "usb":
            return frida_mod.get_usb_device(timeout=5), spec
        if ":" in spec:
            return frida_mod.get_device_manager().add_remote_device(spec), spec
        return frida_mod.get_device(spec, timeout=5), spec
    except FridaError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise FridaError(f"Failed to acquire Frida device {spec!r}: {exc}", code="FRIDA_MISSING") from exc


def _resolve_target_for_frida(target: Any) -> Any:
    if isinstance(target, bool) or target in (None, ""):
        raise FridaError("Process target (name, executable path, or PID) is required.", code="FRIDA_ERROR")
    if isinstance(target, int):
        return int(target)
    text = str(target).strip()
    if text.isdigit():
        return int(text)
    return text


def list_processes(settings: Optional[Dict[str, Any]] = None, *, device: str = "", filter_pattern: str = "") -> Dict[str, Any]:
    """Enumerate processes visible on the selected Frida device."""
    cfg = resolve_config(settings)
    dev, dev_name = get_device(cfg, device_override=device)
    try:
        raw_procs = dev.enumerate_processes()
    except Exception as exc:  # noqa: BLE001
        raise FridaError(f"Failed to enumerate Frida processes: {exc}", code="FRIDA_ERROR") from exc
    filt = str(filter_pattern or "").strip().lower()
    items = []
    for p in raw_procs:
        pid = getattr(p, "pid", None) if not isinstance(p, dict) else p.get("pid")
        name = str(getattr(p, "name", "") if not isinstance(p, dict) else p.get("name", ""))
        if filt and filt not in name.lower() and filt != str(pid):
            continue
        items.append({"pid": pid, "name": name})
    return {"device": dev_name, "count": len(items), "processes": items[:500], "truncated": len(items) > 500}


def list_modules(
    target: Any,
    settings: Optional[Dict[str, Any]] = None,
    *,
    device: str = "",
    filter_pattern: str = "",
) -> Dict[str, Any]:
    """Attach briefly (read-only) to list loaded modules and base addresses."""
    cfg = resolve_config(settings)
    dev, dev_name = get_device(cfg, device_override=device)
    tgt = _resolve_target_for_frida(target)
    session = None
    script = None
    try:
        session = dev.attach(tgt)
        script = session.create_script(
            "'use strict'; rpc.exports = { mods: function () { return Process.enumerateModules().map(function (m) { return {name: m.name, base: m.base.toString(), size: m.size, path: m.path}; }); } };"
        )
        script.load()
        raw_mods = script.exports_sync.mods()
    except Exception as exc:  # noqa: BLE001
        msg = str(exc)
        code = "FRIDA_NOT_FOUND" if "unable to find" in msg.lower() or "not found" in msg.lower() else "FRIDA_ERROR"
        raise FridaError(f"Failed to inspect modules for {target!r}: {msg}", code=code) from exc
    finally:
        for obj, meth in ((script, "unload"), (session, "detach")):
            if obj is not None:
                try:
                    getattr(obj, meth)()
                except Exception:  # noqa: BLE001
                    pass

    filt = str(filter_pattern or "").strip().lower()
    mods = [
        m for m in (raw_mods or [])
        if isinstance(m, dict) and (not filt or filt in str(m.get("name") or "").lower() or filt in str(m.get("path") or "").lower())
    ]
    return {"device": dev_name, "target": str(target), "count": len(mods), "modules": mods[:500], "truncated": len(mods) > 500}


def _validate_positive_float(value: Any, name: str, *, maximum: Optional[float] = None) -> float:
    if isinstance(value, bool):
        raise FridaError(f"Invalid {name} {value!r}.", code="FRIDA_ERROR")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise FridaError(f"Invalid {name} {value!r}: {exc}", code="FRIDA_ERROR") from exc
    if not math.isfinite(num) or num <= 0:
        raise FridaError(f"Invalid {name} {value!r}; expected finite > 0.", code="FRIDA_ERROR")
    if maximum is not None and num > maximum:
        return float(maximum)
    return num


def _validate_positive_int(value: Any, name: str, *, maximum: Optional[int] = None) -> int:
    if isinstance(value, bool):
        raise FridaError(f"Invalid {name} {value!r}.", code="FRIDA_ERROR")
    try:
        num = int(value)
    except (TypeError, ValueError) as exc:
        raise FridaError(f"Invalid {name} {value!r}: {exc}", code="FRIDA_ERROR") from exc
    if num <= 0:
        raise FridaError(f"Invalid {name} {num}; expected > 0.", code="FRIDA_ERROR")
    if maximum is not None and num > maximum:
        return int(maximum)
    return num


def capture_scenario(
    target: Any,
    hooks: Any,
    *,
    duration_sec: float = 3.0,
    spawn: bool = False,
    scenario: str = "",
    stalker_module: str = "",
    max_events: int = 2000,
    capture_id: str = "",
    module_name: str = "",
    static_image_base: Any = None,
    runtime_module_base: Any = None,
    device: str = "",
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Attach/spawn *target*, run hook & optional Stalker capture, and persist a JSON ledger."""
    cfg = resolve_config(settings)
    dev, dev_name = get_device(cfg, device_override=device)
    dur = _validate_positive_float(duration_sec, "duration_sec", maximum=core_frida.MAX_DURATION_SEC)
    cap_events = _validate_positive_int(max_events, "max_events", maximum=core_frida.MAX_CAPTURE_EVENTS)

    try:
        norm_hooks = core_frida.normalize_hook_specs(
            hooks,
            static_image_base=static_image_base,
            runtime_module_base=runtime_module_base,
            module_name=module_name,
        )
        cid = core_frida.validate_capture_id(capture_id) if capture_id else f"cap-{core_frida.capture_digest(str(target), scenario)}-{uuid.uuid4().hex[:6]}"
    except ValueError as exc:
        raise FridaError(str(exc), code="FRIDA_ERROR") from exc

    agent_js = core_frida.build_capture_agent_js(
        norm_hooks,
        stalker_module=stalker_module,
        max_events=cap_events,
    )

    events: List[Dict[str, Any]] = []
    hook_errors: List[Dict[str, Any]] = []
    ready_hooks: List[Dict[str, Any]] = []
    coverage_rvas: List[str] = []
    truncated = False
    lock = threading.Lock()
    done_ev = threading.Event()
    spawned_pid: Optional[int] = None
    session = None
    script = None

    def _on_message(message: dict, _data: Any) -> None:
        nonlocal truncated
        if not isinstance(message, dict):
            return
        if message.get("type") == "error":
            with lock:
                hook_errors.append({"error": str(message.get("description") or message)})
            return
        if message.get("type") != "send":
            return
        payload = message.get("payload")
        if not isinstance(payload, dict):
            return
        kind = payload.get("type")
        with lock:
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

    try:
        if spawn:
            tgt_path = str(target or "").strip()
            if not tgt_path:
                raise FridaError("Executable path/identifier is required with spawn=True.", code="FRIDA_ERROR")
            spawned_pid = dev.spawn([tgt_path])
            session = dev.attach(spawned_pid)
        else:
            session = dev.attach(_resolve_target_for_frida(target))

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
    except FridaError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise FridaError(f"Frida capture failed for {target!r}: {exc}", code="FRIDA_ERROR") from exc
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

    doc: Dict[str, Any] = {
        "id": cid,
        "target": str(target),
        "scenario": str(scenario or ""),
        "device": dev_name,
        "spawn": bool(spawn),
        "runtime_module_base": hex(core_frida.parse_frida_ea(runtime_module_base)) if core_frida.parse_frida_ea(runtime_module_base) is not None else None,
        "static_image_base": hex(core_frida.parse_frida_ea(static_image_base)) if core_frida.parse_frida_ea(static_image_base) is not None else None,
        "module_name": str(module_name or "").strip() or None,
        "stalker_module": str(stalker_module or "").strip() or None,
        "hooks": norm_hooks,
        "ready_hooks": ready_hooks,
        "hook_errors": hook_errors,
        "events": events,
        "coverage_rvas": coverage_rvas,
        "truncated": truncated,
        "created_at": time.time(),
    }
    doc["summary"] = core_frida.summarize_capture(doc)
    out_path = _safe_capture_path(cid)
    _atomic_write_text(out_path, json.dumps(doc, indent=2, default=str))
    doc["path"] = str(out_path)
    return doc


def load_capture(capture_id: str) -> Dict[str, Any]:
    """Load a persisted capture by ID with path-containment verification."""
    try:
        path = _safe_capture_path(capture_id)
    except ValueError as exc:
        raise FridaError(str(exc), code="FRIDA_ERROR") from exc
    if not path.is_file():
        raise FridaError(f"Frida capture {capture_id!r} not found.", code="FRIDA_NOT_FOUND")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FridaError(f"Failed to read Frida capture {capture_id!r}: {exc}", code="FRIDA_ERROR") from exc
    if not isinstance(data, dict):
        raise FridaError(f"Malformed Frida capture {capture_id!r}.", code="FRIDA_ERROR")
    data.setdefault("id", capture_id)
    return data


def list_captures() -> List[Dict[str, Any]]:
    """Return metadata summaries for all saved Frida captures."""
    root = captures_dir()
    if not root.is_dir():
        return []
    out: List[Dict[str, Any]] = []
    root_real = os.path.realpath(str(root))
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or entry.suffix.lower() != ".json" or not entry.is_file():
            continue
        if not os.path.realpath(str(entry)).startswith(root_real + os.sep):
            continue
        try:
            doc = json.loads(entry.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        summary = doc.get("summary") if isinstance(doc.get("summary"), dict) else core_frida.summarize_capture(doc)
        out.append({
            "id": doc.get("id") or entry.stem,
            "target": doc.get("target") or "",
            "scenario": doc.get("scenario") or "",
            "event_count": summary.get("event_count", 0),
            "unique_hooks": summary.get("unique_hooks", 0),
            "coverage_block_count": summary.get("coverage_block_count", 0),
            "truncated": bool(doc.get("truncated")),
            "created_at": doc.get("created_at"),
            "path": str(entry),
        })
    return out


def compare_captures(capture_a: str, capture_b: str) -> Dict[str, Any]:
    """Compare two saved captures by ID."""
    return core_frida.compare_process_captures(load_capture(capture_a), load_capture(capture_b))


def correlate_to_ghidra(
    ghidra_client: Any,
    capture_id: str,
    *,
    apply_comments: bool = False,
) -> Dict[str, Any]:
    """Map captured runtime events onto the active Ghidra program and optionally annotate comments."""
    capture = load_capture(capture_id)
    prog = ghidra_client.get("program")
    if not isinstance(prog, dict) or prog.get("success") is False or prog.get("error"):
        raise FridaError("Failed to query active Ghidra /program metadata.", code="FRIDA_ERROR")
    info = prog.get("result") if isinstance(prog.get("result"), dict) else prog
    g_base = info.get("imageBase") or info.get("image_base")
    if g_base in (None, ""):
        raise FridaError("Active Ghidra program did not report an imageBase.", code="FRIDA_ERROR")

    fn_resp = ghidra_client.get("functions", {"limit": 1000})
    fn_list: List[Dict[str, Any]] = []
    if isinstance(fn_resp, dict):
        if isinstance(fn_resp.get("result"), list):
            fn_list = [f for f in fn_resp["result"] if isinstance(f, dict)]
        elif isinstance(fn_resp.get("data"), list):
            fn_list = [f for f in fn_resp["data"] if isinstance(f, dict)]

    program_name = str(info.get("name") or info.get("programName") or "").strip()
    executable_path = str(
        info.get("path")
        or info.get("executablePath")
        or info.get("executable_path")
        or info.get("executable")
        or ""
    ).strip()

    try:
        corr = core_frida.correlate_capture_with_static(
            capture,
            g_base,
            fn_list,
            program_name=program_name,
            executable_path=executable_path,
        )
    except ValueError as exc:
        raise FridaError(str(exc), code="FRIDA_ERROR") from exc

    applied = 0
    failed = 0
    if apply_comments and hasattr(ghidra_client, "patch"):
        for ann in corr["annotations"]:
            res = ghidra_client.patch(f"functions/{ann['static_addr']}", {"comment": ann["comment"]})
            if isinstance(res, dict) and res.get("success", True) is not False and not res.get("error"):
                applied += 1
            else:
                failed += 1
    corr["applied_comments"] = applied
    corr["failed_comments"] = failed
    return corr


def dump_memory(
    target: Any,
    address: Any,
    size: int,
    *,
    output_path: str = "",
    device: str = "",
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Read raw bytes from a live process via Frida and write them safely to disk."""
    cfg = resolve_config(settings)
    dev, dev_name = get_device(cfg, device_override=device)
    ea = core_frida.parse_frida_ea(address)
    if ea is None:
        raise FridaError(f"Invalid memory dump address {address!r}.", code="FRIDA_ERROR")
    if isinstance(size, bool):
        raise FridaError(f"Invalid memory dump size {size!r}.", code="FRIDA_ERROR")
    try:
        nbytes = int(size)
    except (TypeError, ValueError) as exc:
        raise FridaError(f"Invalid memory dump size {size!r}: {exc}", code="FRIDA_ERROR") from exc
    if nbytes <= 0 or nbytes > core_frida.MAX_DUMP_BYTES:
        raise FridaError(
            f"Memory dump size {nbytes} out of range (1..{core_frida.MAX_DUMP_BYTES}).",
            code="FRIDA_ERROR",
        )

    session = None
    script = None
    raw_bytes = b""
    try:
        session = dev.attach(_resolve_target_for_frida(target))
        script = session.create_script(
            "'use strict'; rpc.exports = { dump: function (a, n) { return ptr(a).readByteArray(n); } };"
        )
        script.load()
        res = script.exports_sync.dump(hex(ea), nbytes)
        raw_bytes = bytes(res or b"")
    except FridaError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise FridaError(f"Frida memory dump failed at {hex(ea)}: {exc}", code="FRIDA_ERROR") from exc
    finally:
        for obj, meth in ((script, "unload"), (session, "detach")):
            if obj is not None:
                try:
                    getattr(obj, meth)()
                except Exception:  # noqa: BLE001
                    pass

    if output_path:
        dest = Path(os.path.abspath(os.path.expanduser(str(output_path))))
        if os.path.islink(str(dest)):
            raise FridaError(f"Refusing symlink dump output path {dest}.", code="FRIDA_ERROR")
    else:
        dest = dumps_dir() / f"dump_{hex(ea)}_{uuid.uuid4().hex[:8]}.bin"

    _atomic_write_bytes(dest, raw_bytes)
    return {
        "device": dev_name,
        "target": str(target),
        "address": hex(ea),
        "requested_size": nbytes,
        "actual_size": len(raw_bytes),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "path": str(dest),
    }


def run_custom_script(
    target: Any,
    script_source: str,
    *,
    duration_sec: float = 2.0,
    spawn: bool = False,
    device: str = "",
    settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute an analyst-supplied Frida script when ``allow_custom_script`` is enabled."""
    cfg = resolve_config(settings)
    require_enabled(cfg)
    if not cfg.get("allow_custom_script"):
        raise FridaError(
            'Refusing arbitrary Frida script without allow_custom_script=True (GHYDRA_FRIDA_ALLOW_CUSTOM_SCRIPT=1).',
            code="FRIDA_SCRIPT_REFUSED",
        )
    code_text = str(script_source or "").strip()
    if not code_text:
        raise FridaError("script_source must not be empty.", code="FRIDA_ERROR")
    dur = _validate_positive_float(duration_sec, "duration_sec", maximum=core_frida.MAX_DURATION_SEC)
    dev, dev_name = get_device(cfg, device_override=device)

    messages: List[Any] = []
    errors: List[str] = []
    spawned_pid: Optional[int] = None
    session = None
    script = None

    def _on_msg(msg: dict, _data: Any) -> None:
        if not isinstance(msg, dict):
            return
        if msg.get("type") == "error":
            errors.append(str(msg.get("description") or msg))
        elif len(messages) < core_frida.MAX_CAPTURE_EVENTS:
            messages.append(msg.get("payload") if msg.get("type") == "send" else msg)

    try:
        if spawn:
            spawned_pid = dev.spawn([str(target)])
            session = dev.attach(spawned_pid)
        else:
            session = dev.attach(_resolve_target_for_frida(target))
        script = session.create_script(code_text)
        script.on("message", _on_msg)
        script.load()
        if spawned_pid is not None:
            dev.resume(spawned_pid)
        time.sleep(dur)
    except FridaError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise FridaError(f"Custom Frida script failed: {exc}", code="FRIDA_ERROR") from exc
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

    return {
        "device": dev_name,
        "target": str(target),
        "message_count": len(messages),
        "messages": messages,
        "errors": errors,
    }
