#!/usr/bin/env python3
"""Offline integration tests for Phase 1 IDA Pro MCP support.

Requires neither Ghidra nor an installed IDA Pro / idalib license. Starts a
lightweight HTTP/1.1 JSON-RPC fake implementing the ``mrexodia/ida-pro-mcp``
protocol (``POST /mcp`` + ``GET /output/<id>.json`` + discovery files) and tests
configuration precedence, security guardrails, 3-channel error classification,
retry safety, RVA/MD5 correlation, truncation download, Click CLI commands, and
``ghydra doctor``.

Run with:  python tests/test_ida.py
"""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from click.testing import CliRunner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import bridge_mcp_hydra as bridge  # noqa: E402
from ghydra import doctor  # noqa: E402
from ghydra import ida as ida_helper  # noqa: E402
from ghydra import mcpconfig  # noqa: E402
from ghydra import report as report_module  # noqa: E402
from ghydra.cli.main import cli  # noqa: E402
from ghydra.config.config_manager import ConfigManager  # noqa: E402
from ghydra.config.defaults import GhidraConfig  # noqa: E402
from ghydra.core import ida_sync as ida_sync_core  # noqa: E402
from ghydra.target import TargetDescriptor  # noqa: E402


def _make_fake_popen(returncode=0, stdout="", stderr="", pid=424242, callback=None):
    class _FakePopen:
        def __init__(self, cmd, **kwargs):
            self.cmd = cmd
            self.kwargs = kwargs
            self.pid = pid
            self.returncode = returncode

        def communicate(self, timeout=None):
            if callback is not None:
                callback(self.cmd, self.kwargs)
            return stdout, stderr

        def kill(self):
            return None

    return _FakePopen


class _FakeIDAState:
    """Mutable behavior table for a local fake ida-pro-mcp server."""

    def __init__(self, *, module: str = "sample.exe", md5: str = "aa" * 16, base: str = "0x140000000") -> None:
        self.module = module
        self.input_path = f"/bins/{module}"
        self.idb_path = f"/bins/{module}.i64"
        self.md5 = md5
        self.sha256 = "bb" * 32
        self.imagebase = base
        self.hexrays_ready = True
        self.busy = False
        self.calls: list[dict] = []
        self.drop_first_for: set[str] = set()
        self.overflow_payload = {"items": ["full-data"], "count": 1}
        self.list_funcs_response = None
        self.functions_list = [
            {"addr": "0x140001000", "name": "sub_140001000", "size": "0x40"},
            {"addr": "0x140001100", "name": "ida_custom_fn", "size": "0x20"},
        ]
        self.renames_applied: list[dict] = []
        self.comments_applied: list[dict] = []
        self.types_applied: list[dict] = []


def _make_handler(state: _FakeIDAState):
    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):  # noqa: A002
            return

        def _send_json(self, status: int, body: dict) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):  # noqa: N802
            if self.path == "/output/full-123.json":
                self._send_json(200, state.overflow_payload)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            req = json.loads(raw.decode("utf-8"))
            req_id = req.get("id", 1)
            method = req.get("method", "")
            params = req.get("params") or {}

            if method == "tools/list":
                self._send_json(200, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {"name": "decompile", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object"}},
                            {"name": "rename_funcs", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object"}},
                            {
                                "name": "echo_typed",
                                "annotations": {"readOnlyHint": True},
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"count": {"type": "integer"}, "flag": {"type": "boolean"}},
                                },
                            },
                        ]
                    },
                })
                return

            if method == "resources/read":
                uri = params.get("uri")
                if uri == "ida://idb/metadata":
                    meta = {
                        "path": state.input_path,
                        "module": state.module,
                        "base": state.imagebase,
                        "size": "0x20000",
                        "md5": state.md5,
                        "sha256": state.sha256,
                        "crc32": "0x12345678",
                        "filesize": 131072,
                    }
                    self._send_json(200, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(meta)}]},
                    })
                    return
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": f"Unknown resource {uri}"}})
                return

            if method != "tools/call":
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})
                return

            tool = params.get("name", "")
            args = params.get("arguments") or {}
            state.calls.append({"tool": tool, "args": args, "path": self.path})

            if tool in state.drop_first_for:
                state.drop_first_for.remove(tool)
                # Close socket abruptly after reading the request to simulate mid-reply TCP reset.
                self.connection.shutdown(socket.SHUT_RDWR)
                self.connection.close()
                return

            if tool == "server_health":
                if state.busy:
                    payload = {"status": "busy", "busy_tool": "survey_binary", "busy_sec": 4.2, "queued_calls": 1}
                else:
                    payload = {
                        "status": "ok",
                        "uptime_sec": 12.5,
                        "idb_path": state.idb_path,
                        "module": state.module,
                        "input_path": state.input_path,
                        "imagebase": state.imagebase,
                        "auto_analysis_ready": True,
                        "hexrays_ready": state.hexrays_ready,
                    }
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": payload, "isError": False}})
                return

            if tool == "survey_binary":
                payload = {
                    "metadata": {"module": state.module, "md5": state.md5, "path": state.input_path},
                    "statistics": {"function_count": 42, "string_count": 7, "segment_count": 3},
                    "entrypoints": [{"name": "main", "addr": "0x140001000"}],
                }
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": payload, "isError": False}})
                return

            if tool == "list_funcs":
                if state.list_funcs_response is not None:
                    self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": state.list_funcs_response})
                    return
                payload = [{"data": list(state.functions_list), "next_offset": None, "total": len(state.functions_list)}]
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": {"result": payload}, "isError": False}})
                return

            if tool == "rename":
                batch = args.get("batch") or {}
                items = batch.get("func") or []
                dry = bool(batch.get("dry_run"))
                out_funcs = []
                for it in items:
                    out_funcs.append({"addr": it.get("addr"), "new": it.get("name"), "dry_run": dry})
                    if not dry:
                        state.renames_applied.append(dict(it))
                self._send_json(200, {
                    "jsonrpc": "2.0", "id": req_id,
                    "result": {"structuredContent": {"func": out_funcs, "summary": {"total": len(out_funcs), "ok": len(out_funcs), "failed": 0, "dry_run": dry}}, "isError": False},
                })
                return

            if tool == "set_comments":
                items = args.get("items") or []
                if isinstance(items, dict):
                    items = [items]
                out_cmts = []
                for it in items:
                    state.comments_applied.append(dict(it))
                    out_cmts.append({"addr": it.get("addr")})
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": {"result": out_cmts}, "isError": False}})
                return

            if tool == "set_type":
                edits = args.get("edits") or []
                if isinstance(edits, dict):
                    edits = [edits]
                out_types = []
                for ed in edits:
                    state.types_applied.append(dict(ed))
                    out_types.append({"edit": ed, "kind": ed.get("kind", "function"), "ok": True})
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": {"result": out_types}, "isError": False}})
                return

            if tool == "lookup_funcs":
                q = args.get("queries")
                if q == "missing_fn":
                    payload = [{"query": q, "fn": None, "error": "Not found"}]
                else:
                    payload = [{"query": q, "fn": {"addr": "0x140001000", "name": str(q), "size": "0x40"}, "error": None}]
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": {"result": payload}, "isError": False}})
                return

            if tool == "decompile":
                if not state.hexrays_ready:
                    payload = {"addr": args.get("addr"), "code": None, "error": "Hex-Rays decompiler is not available"}
                else:
                    payload = {"addr": args.get("addr"), "code": "int main(void) { return 0; }", "lines": 1}
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": payload, "isError": False}})
                return

            if tool == "disasm":
                payload = {"addr": args.get("addr"), "name": "main", "lines": ["push rbp", "mov rbp, rsp", "ret"]}
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": payload, "isError": False}})
                return

            if tool == "xref_query":
                payload = [{
                    "addr": "0x140001000",
                    "xrefs": [{"direction": "to", "type": "code", "addr": "0x140001200", "from": "0x140001200", "to": "0x140001000", "fn": {"name": "start"}}],
                    "more": False,
                }]
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": {"result": payload}, "isError": False}})
                return

            if tool == "find_regex":
                payload = {"n": 1, "matches": [{"addr": "0x140005000", "string": "hello world"}], "cursor": {"done": True}}
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": payload, "isError": False}})
                return

            if tool == "truncated_demo":
                self._send_json(200, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "structuredContent": {"preview": "partial"},
                        "isError": False,
                        "_meta": {"ida_mcp": {"output_truncated": True, "total_chars": 90000, "download_url": "/output/full-123.json"}},
                    },
                })
                return

            if tool == "rpc_error_locked":
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "Database IDB is locked by another process"}})
                return

            if tool == "mcp_error_flag":
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": "Address not mapped: 0xdeadbeef"}]}})
                return

            if tool in ("rename_funcs", "echo_typed"):
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": {"ok": True, "echo": args, "path": self.path}, "isError": False}})
                return

            if tool == "export_funcs":
                fmt = (args or {}).get("format", "json")
                funcs_out = []
                if fmt == "prototypes":
                    funcs_out = [
                        {
                            "addr": fn.get("addr", ""),
                            "name": fn.get("name", ""),
                            "prototype": fn.get("prototype") or "",
                        }
                        for fn in (getattr(state, "functions_list", None) or [])
                        if isinstance(fn, dict)
                    ]
                self._send_json(200, {
                    "jsonrpc": "2.0", "id": req_id,
                    "result": {"structuredContent": {"format": fmt, "functions": funcs_out}, "isError": False},
                })
                return

            self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"structuredContent": {"tool": tool, "args": args}, "isError": False}})

    return _Handler


class _ServerFixture:
    def __init__(self, state: _FakeIDAState) -> None:
        self.state = state
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


class ConfigAndSecurityTests(unittest.TestCase):
    def test_disabled_by_default_and_config_beats_env(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            cfg = ida_helper.resolve_config({})
            self.assertFalse(cfg["enabled"])
            self.assertEqual("default", cfg["source"])
            with self.assertRaises(ida_helper.IDAError) as ctx:
                ida_helper.require_enabled(cfg)
            self.assertEqual("IDA_DISABLED", ctx.exception.code)

        with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False):
            env_cfg = ida_helper.resolve_config({})
            self.assertTrue(env_cfg["enabled"])
            self.assertEqual("env", env_cfg["source"])

            overridden = ida_helper.resolve_config({"enabled": False})
            self.assertFalse(overridden["enabled"])
            self.assertEqual("config", overridden["source"])

    def test_config_round_trip_and_manager(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = GhidraConfig(
                ida_enabled=True,
                ida_host="127.0.0.1",
                ida_port=13437,
                ida_url="",
                ida_allow_remote=False,
                ida_allow_unsafe=True,
            )
            with mock.patch.object(ConfigManager, "CONFIG_DIR", Path(tmp)), \
                    mock.patch.object(ConfigManager, "CONFIG_FILE", Path(tmp) / "config.json"):
                ConfigManager.save(cfg)
                loaded = ConfigManager.load()
            self.assertTrue(loaded.ida_enabled)
            self.assertEqual(13437, loaded.ida_port)
            self.assertTrue(loaded.ida_allow_unsafe)
            self.assertFalse(loaded.ida_allow_remote)
            self.assertTrue(loaded.ida_section()["enabled"])

    def test_loopback_and_unsafe_guardrails(self):
        with self.assertRaises(ida_helper.IDAError) as ctx:
            ida_helper.Client(url="http://192.168.1.55:13337/mcp")
        self.assertEqual("IDA_REMOTE_REFUSED", ctx.exception.code)

        remote_ok = ida_helper.Client(url="http://192.168.1.55:13337/mcp", allow_remote=True)
        self.assertEqual("http://192.168.1.55:13337/mcp", remote_ok.endpoint)

        with self.assertRaises(ida_helper.IDAError) as ctx_u:
            ida_helper.Client(url="http://127.0.0.1:13337/mcp?ext=unsafe")
        self.assertEqual("IDA_UNSAFE_REFUSED", ctx_u.exception.code)

        client = ida_helper.Client(port=13337)
        with self.assertRaises(ida_helper.IDAError) as ctx_tool:
            client.call_tool("py_eval", {"code": "1+1"})
        self.assertEqual("IDA_UNSAFE_REFUSED", ctx_tool.exception.code)

        unsafe_client = ida_helper.Client(port=13337, allow_unsafe=True)
        self.assertIn("ext=unsafe", unsafe_client.endpoint)


class DiscoveryAndCorrelationTests(unittest.TestCase):
    def test_discovery_wildcard_dead_pid_and_ambiguity(self):
        s1 = _FakeIDAState(module="alpha.exe", md5="11" * 16)
        s2 = _FakeIDAState(module="beta.exe", md5="22" * 16)
        with _ServerFixture(s1) as srv1, _ServerFixture(s2) as srv2, tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            # Live instance 1 listening with wildcard host 0.0.0.0 -> normalized to 127.0.0.1
            (d / f"instance_{srv1.port}.json").write_text(json.dumps({
                "host": "0.0.0.0", "port": srv1.port, "pid": os.getpid(),
                "binary": "alpha.exe", "backend": "gui",
            }), encoding="utf-8")
            # Live instance 2 as idalib worker
            (d / f"instance_{srv2.port}.json").write_text(json.dumps({
                "host": "127.0.0.1", "port": srv2.port, "pid": os.getpid(),
                "binary": "beta.exe", "backend": "worker",
            }), encoding="utf-8")
            # Dead PID entry must be filtered out when check_pid=True
            (d / "instance_19999.json").write_text(json.dumps({
                "host": "127.0.0.1", "port": 19999, "pid": 9999999,
                "binary": "ghost.exe", "backend": "gui",
            }), encoding="utf-8")

            with mock.patch.object(ida_helper, "_pid_alive", side_effect=lambda p: int(p) == os.getpid()):
                found = ida_helper.discover_instances(d, check_pid=True, probe=True)

            self.assertEqual(2, len(found))
            self.assertEqual({"127.0.0.1"}, {inst["host"] for inst in found})
            with self.assertRaises(ida_helper.IDAError) as amb:
                ida_helper.select_instance(found)
            self.assertEqual("IDA_AMBIGUOUS_INSTANCE", amb.exception.code)

            chosen = ida_helper.select_instance(found, md5="22" * 16)
            self.assertEqual(srv2.port, chosen["port"])

            with self.assertRaises(ida_helper.IDAError) as mismatch:
                ida_helper.select_instance(found, md5="ff" * 16)
            self.assertEqual("IDA_NOT_SAME_BINARY", mismatch.exception.code)

    def test_correlate_target_and_address_translation(self):
        ghidra = {
            "name": "sample.exe",
            "executablePath": "/work/sample.exe",
            "executableMD5": "aa" * 16,
            "imageBase": "0x10000000",
        }
        ida_meta = {
            "module": "sample.exe",
            "path": r"C:\bins\sample.exe",
            "md5": "AA" * 16,
            "base": "0x140000000",
        }
        corr = ida_helper.correlate_target(ghidra, ida_meta)
        self.assertEqual("md5", corr["matched_by"])
        self.assertEqual("0x10001234", ida_helper.ida_to_ghidra_address("0x140001234", corr["ida_image_base"], corr["ghidra_image_base"]))
        self.assertEqual("0x140001234", ida_helper.ghidra_to_ida_address("0x10001234", corr["ghidra_image_base"], corr["ida_image_base"]))

        bad_meta = dict(ida_meta, md5="cc" * 16)
        with self.assertRaises(ida_helper.IDAError) as ctx:
            ida_helper.correlate_target(ghidra, bad_meta)
        self.assertEqual("IDA_NOT_SAME_BINARY", ctx.exception.code)


class WireProtocolAndRetryTests(unittest.TestCase):
    def test_three_channel_errors_truncation_and_retry_safety(self):
        state = _FakeIDAState()
        with _ServerFixture(state) as srv:
            client = ida_helper.Client(port=srv.port)
            tools = client.list_tools()
            self.assertTrue(any(t["name"] == "echo_typed" for t in tools))

            # Schema-guided type restoration from tools/list
            typed = client.call_tool("echo_typed", {"count": "5", "flag": "true"})
            self.assertEqual(5, typed["data"]["echo"]["count"])
            self.assertIs(True, typed["data"]["echo"]["flag"])

            # Busy status on health(require_idle=True) vs non-blocking health()
            state.busy = True
            self.assertEqual("busy", client.health(require_idle=False)["status"])
            with self.assertRaises(ida_helper.IDAError) as busy_ctx:
                client.health(require_idle=True)
            self.assertEqual("IDA_BUSY", busy_ctx.exception.code)
            state.busy = False

            # Error channel 1 (JSON-RPC error)
            with self.assertRaises(ida_helper.IDAError) as c1:
                client.call_tool("rpc_error_locked")
            self.assertEqual("IDA_IDB_LOCKED", c1.exception.code)

            # Error channel 2 (isError: True)
            with self.assertRaises(ida_helper.IDAError) as c2:
                client.call_tool("mcp_error_flag")
            self.assertEqual("IDA_NOT_FOUND", c2.exception.code)

            # Error channel 3 (structuredContent business error with isError=False)
            state.hexrays_ready = False
            with self.assertRaises(ida_helper.IDAError) as c3:
                client.decompile("0x140001000")
            self.assertEqual("IDA_NO_HEXRAYS", c3.exception.code)
            state.hexrays_ready = True

            # Output truncation metadata & GET /output/<uuid>.json follow-up
            trunc = client.call_tool("truncated_demo", fetch_full=False)
            self.assertTrue(trunc["truncated"])
            self.assertEqual("/output/full-123.json", trunc["download_url"])
            full = client.call_tool("truncated_demo", fetch_full=True)
            self.assertFalse(full["truncated"])
            self.assertEqual(state.overflow_payload, full["data"])

            # Retry safety: read-only decompile retries reset and succeeds; mutating rename raises IDA_UNCERTAIN without repeating.
            state.calls.clear()
            state.drop_first_for.add("decompile")
            dec = client.decompile("0x140001000")
            self.assertIn("main", dec["data"]["code"])
            self.assertEqual(2, sum(1 for c in state.calls if c["tool"] == "decompile"))

            state.calls.clear()
            state.drop_first_for.add("rename_funcs")
            with self.assertRaises(ida_helper.IDAError) as unc:
                client.call_tool("rename_funcs", {"addr": "0x140001000", "name": "new_name"})
            self.assertEqual("IDA_UNCERTAIN", unc.exception.code)
            self.assertEqual(1, sum(1 for c in state.calls if c["tool"] == "rename_funcs"))


class CLIFlowAndDoctorTests(unittest.TestCase):
    def test_cli_commands_and_doctor(self):
        state = _FakeIDAState()
        runner = CliRunner()
        with _ServerFixture(state) as srv:
            env = {"GHYDRA_IDA": "1"}
            base_args = ["--json", "ida", "status", "--ida-port", str(srv.port)]
            res = runner.invoke(cli, base_args, env=env)
            self.assertEqual(0, res.exit_code, res.output)
            self.assertEqual("sample.exe", json.loads(res.output)["data"]["metadata"]["module"])

            for sub_args in (
                ["ida", "survey", "--ida-port", str(srv.port)],
                ["ida", "functions", "--ida-port", str(srv.port)],
                ["ida", "decompile", "main", "--ida-port", str(srv.port)],
                ["ida", "disasm", "main", "--ida-port", str(srv.port)],
                ["ida", "xrefs", "main", "--ida-port", str(srv.port)],
                ["ida", "strings", "--pattern", "hello", "--ida-port", str(srv.port)],
                ["--dry-run", "ida", "call", "rename_funcs", "--arg", "name=foo"],
            ):
                r = runner.invoke(cli, sub_args, env=env)
                self.assertEqual(0, r.exit_code, f"{sub_args}: {r.output}")

            # Disabled integration fails cleanly with IDA_DISABLED
            r_off = runner.invoke(cli, ["ida", "status", "--ida-port", str(srv.port)], env={"GHYDRA_IDA": "0"})
            self.assertEqual(1, r_off.exit_code)
            self.assertIn("IDA_DISABLED", r_off.output)

            # Doctor checks disabled, live port, and unreachable port
            chk_off = doctor.check_ida(GhidraConfig(ida_enabled=False))
            self.assertEqual(doctor.STATUS_WARN, chk_off.status)
            self.assertTrue(chk_off.hint)

            chk_ok = doctor.check_ida(GhidraConfig(ida_enabled=True, ida_port=srv.port))
            self.assertEqual(doctor.STATUS_OK, chk_ok.status)
            self.assertIn("sample.exe", chk_ok.detail)

            chk_fail = doctor.check_ida(GhidraConfig(ida_enabled=True, ida_port=19998))
            self.assertEqual(doctor.STATUS_FAIL, chk_fail.status)
            self.assertTrue(chk_fail.hint)


class Phase2SyncReportAndBridgeTests(unittest.TestCase):
    def test_pure_ida_sync_planner(self):
        ghidra_fns = [
            {"address": "0x10001000", "name": "decrypt_payload", "comment": "RC4 decrypt"},
            {"address": "0x10001100", "name": "ghidra_named_fn", "comment": ""},
        ]
        ida_fns = [
            {"addr": "0x140001000", "name": "sub_140001000", "comment": ""},
            {"addr": "0x140001100", "name": "ida_custom_fn", "comment": ""},
        ]
        plan = ida_sync_core.plan_sync(
            "ghidra-to-ida", ghidra_fns, ida_fns, "0x10000000", "0x140000000"
        )
        self.assertEqual(2, plan["matched_functions"])
        self.assertEqual(1, len(plan["renames"]))
        self.assertEqual("0x140001000", plan["renames"][0]["target_addr"])
        self.assertEqual("decrypt_payload", plan["renames"][0]["new_name"])
        self.assertEqual(1, len(plan["comments"]))
        self.assertEqual("RC4 decrypt", plan["comments"][0]["comment"])
        self.assertEqual(1, len(plan["conflicts"]))

        overwrite_plan = ida_sync_core.plan_sync(
            "ghidra-to-ida", ghidra_fns, ida_fns, "0x10000000", "0x140000000",
            overwrite_named=True,
        )
        self.assertEqual(2, len(overwrite_plan["renames"]))
        self.assertEqual(0, len(overwrite_plan["conflicts"]))

    def test_ida_sync_annotations_and_cli_dry_run_vs_apply(self):
        state = _FakeIDAState()

        class _FakeGhidraClient:
            def __init__(self):
                self.patched = []

            def get(self, endpoint, params=None):
                if endpoint == "program":
                    return {"success": True, "result": {
                        "name": "sample.exe", "executablePath": "/bins/sample.exe",
                        "executableMD5": state.md5, "imageBase": "0x10000000",
                    }}
                if endpoint == "functions":
                    return {"success": True, "result": [
                        {"address": "0x10001000", "name": "decrypt_payload", "comment": "RC4 decrypt"},
                        {"address": "0x10001100", "name": "FUN_10001100", "comment": ""},
                    ]}
                return {"success": False, "error": f"unexpected GET {endpoint}"}

            def patch(self, endpoint, data):
                self.patched.append((endpoint, dict(data)))
                return {"success": True}

        with _ServerFixture(state) as srv:
            g_client = _FakeGhidraClient()
            i_client = ida_helper.Client(port=srv.port)

            preview = ida_helper.sync_annotations(g_client, i_client, direction="ghidra-to-ida", apply=False)
            self.assertTrue(preview["dry_run"])
            self.assertFalse(preview["applied"])
            self.assertEqual([], state.renames_applied)
            self.assertEqual([], state.comments_applied)

            applied = ida_helper.sync_annotations(g_client, i_client, direction="ghidra-to-ida", apply=True)
            self.assertTrue(applied["applied"])
            self.assertEqual(1, applied["results"]["applied_renames"])
            self.assertEqual(1, applied["results"]["applied_comments"])
            self.assertEqual("decrypt_payload", state.renames_applied[0]["name"])
            self.assertEqual("RC4 decrypt", state.comments_applied[0]["comment"])

            rev = ida_helper.sync_annotations(g_client, i_client, direction="ida-to-ghidra", apply=True)
            self.assertTrue(rev["applied"])
            self.assertEqual(1, rev["results"]["applied_renames"])
            self.assertEqual(("functions/0x10001100", {"name": "ida_custom_fn"}), g_client.patched[0])

            # CLI `ghydra ida sync` dry-run then apply
            runner = CliRunner()
            state.renames_applied.clear()
            with mock.patch("ghydra.cli.main.GhidraHTTPClient", return_value=g_client):
                res_dry = runner.invoke(
                    cli, ["--json", "ida", "sync", "--ida-port", str(srv.port)],
                    env={"GHYDRA_IDA": "1"},
                )
                self.assertEqual(0, res_dry.exit_code, res_dry.output)
                self.assertFalse(json.loads(res_dry.output)["data"]["applied"])
                self.assertEqual([], state.renames_applied)

                res_apply = runner.invoke(
                    cli, ["--json", "ida", "sync", "--apply", "--ida-port", str(srv.port)],
                    env={"GHYDRA_IDA": "1"},
                )
                self.assertEqual(0, res_apply.exit_code, res_apply.output)
                self.assertTrue(json.loads(res_apply.output)["data"]["applied"])
                self.assertEqual(1, len(state.renames_applied))

    def test_report_with_ida_markdown_and_json(self):
        state = _FakeIDAState()
        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            bin_path = os.path.join(tmp, "sample.exe")
            with open(bin_path, "wb") as handle:
                handle.write(b"MZ" + b"\x00" * 64)

            class _FakeReportGhidraClient:
                def __init__(self, *args, **kwargs):
                    self.host = "127.0.0.1"
                    self.port = 8192

                def get(self, endpoint, params=None):
                    if endpoint in ("program", "/program"):
                        return {"success": True, "result": {
                            "name": "sample.exe", "path": bin_path, "executablePath": bin_path,
                            "executableMD5": state.md5, "imageBase": "0x10000000",
                            "statistics": {"functionCount": 2},
                        }}
                    if endpoint == "functions":
                        return {
                            "success": True,
                            "result": [
                                {"address": "0x10001000", "name": "decrypt_payload"},
                                {"address": "0x10001200", "name": "ghidra_only_fn"},
                            ],
                            "meta": {"total": 2},
                        }
                    if endpoint.startswith("functions/0x") and endpoint.endswith("/decompile"):
                        return {"success": True, "result": {"functionName": "decrypt_payload", "decompilation": "void decrypt_payload(void) {}"}}
                    return {"success": True, "result": [], "meta": {"total": 0}}

            req = report_module.ReportRequest(
                binary=bin_path, with_kuna=False, with_headless=False,
                with_ida=True, ida_port=srv.port,
                ida_config={"enabled": True, "port": srv.port},
            )
            with mock.patch.object(report_module, "api_answers", return_value=True), \
                    mock.patch.object(report_module, "GhidraHTTPClient", _FakeReportGhidraClient):
                rep = report_module.build_report(req)

            self.assertTrue(rep["ida"]["enabled"])
            self.assertEqual(2, rep["ida"]["function_total"])
            self.assertEqual(1, rep["ida_comparison"]["both_count"])
            self.assertEqual(1, rep["ida_comparison"]["only_ghidra_count"])
            self.assertEqual(1, rep["ida_comparison"]["only_ida_count"])
            self.assertTrue(rep["ida_code"])
            md = report_module.render_markdown(rep)
            self.assertIn("## What IDA Pro found", md)
            self.assertIn("## Ghidra vs IDA Pro", md)
            self.assertIn("## What Hex-Rays recovered", md)

    def test_bridge_ida_tool_group_and_mcp_calls(self):
        expected_tools = {
            "ida_instances", "ida_status", "ida_survey", "ida_functions",
            "ida_decompile", "ida_disasm", "ida_xrefs", "ida_strings",
            "ida_correlate", "ida_sync", "ida_call",
            "ida_export_start", "ida_export_status", "ida_export_read",
        }
        registered = set(bridge.mcp._tool_manager._tools)
        self.assertTrue(expected_tools.issubset(registered))
        for name in expected_tools:
            self.assertIn(name, bridge.FORMATTERS)
            self.assertEqual("ida", bridge._tool_group(name))

        original_tools = dict(bridge.mcp._tool_manager._tools)
        original_groups = set(bridge._loaded_groups)
        bridge._tool_stash.clear()
        try:
            bridge.apply_tool_groups("core")
            for name in expected_tools:
                self.assertNotIn(name, bridge.mcp._tool_manager._tools)
            bridge.tools_load_group.__wrapped__(group="ida")
            for name in expected_tools:
                self.assertIn(name, bridge.mcp._tool_manager._tools)

            state = _FakeIDAState()
            with _ServerFixture(state) as srv, mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False):
                status_env = bridge.ida_status.__wrapped__(ida_port=srv.port)
                self.assertTrue(status_env["success"])
                self.assertEqual("sample.exe", status_env["result"]["metadata"]["module"])

                dec_env = bridge.ida_decompile.__wrapped__(target="main", ida_port=srv.port)
                self.assertTrue(dec_env["success"])
                self.assertIn("return 0", dec_env["result"]["code"])

                call_env = bridge.ida_call.__wrapped__(
                    tool="echo_typed", tool_arguments='{"count": "7", "flag": "true"}', ida_port=srv.port
                )
                self.assertTrue(call_env["success"])
                self.assertEqual(7, call_env["result"]["data"]["echo"]["count"])
                self.assertIs(True, call_env["result"]["data"]["echo"]["flag"])

                inst_env = bridge.ida_instances.__wrapped__()
                self.assertTrue(inst_env["success"])

                str_env = bridge.ida_strings.__wrapped__(pattern="flag", ida_port=srv.port)
                self.assertTrue(str_env["success"])
                self.assertIn("matches", str_env["result"])

                class _CorrGhidra:
                    def get(self, endpoint, params=None):
                        return {"success": True, "result": {
                            "name": "sample.exe", "executablePath": state.input_path,
                            "executableMD5": state.md5, "imageBase": "0x10000000",
                        }}

                with mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                        mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, **kw: _CorrGhidra().get(ep)):
                    corr_env = bridge.ida_correlate.__wrapped__(ida_addr="0x140001000", ida_port=srv.port)
                self.assertTrue(corr_env["success"], corr_env)
                self.assertEqual("0x10001000", corr_env["result"]["translated_ghidra_address"])
                self.assertIn("Ghidra <-> IDA correlation", bridge.format_ida_result(corr_env))

                survey_text = bridge.format_ida_result({"success": True, "result": {
                    "metadata": {"module": "hostname.exe", "md5": "abcd"},
                    "statistics": {"total_functions": 37, "total_strings": 100, "total_segments": 7},
                }})
                self.assertIn("Functions: 37  Strings: 100  Segments: 7", survey_text)

                unsafe_env = bridge.ida_call.__wrapped__(
                    tool="py_eval", tool_arguments='{"code": "1"}', ida_port=srv.port
                )
                self.assertFalse(unsafe_env["success"])
                self.assertEqual("IDA_UNSAFE_REFUSED", unsafe_env["error"]["code"])
        finally:
            bridge.mcp._tool_manager._tools.clear()
            bridge.mcp._tool_manager._tools.update(original_tools)
            bridge._tool_stash.clear()
            bridge._loaded_groups = original_groups

    def test_signature_sync_target_descriptor_md5_and_mcp_config(self):
        state = _FakeIDAState()

        class _SigGhidraClient:
            def __init__(self):
                self.patched = []

            def get(self, endpoint, params=None):
                if endpoint == "program":
                    return {"success": True, "result": {
                        "name": "sample.exe", "executablePath": "/bins/sample.exe",
                        "executableMD5": state.md5, "imageBase": "0x10000000",
                    }}
                if endpoint == "functions":
                    return {"success": True, "result": [
                        {
                            "address": "0x10001000", "name": "decrypt_payload",
                            "signature": "int decrypt_payload(char *buf, int len)",
                        },
                    ]}
                return {"success": False}

            def patch(self, endpoint, data):
                self.patched.append((endpoint, dict(data)))
                return {"success": True}

        with _ServerFixture(state) as srv:
            g_client = _SigGhidraClient()
            i_client = ida_helper.Client(port=srv.port)
            res = ida_helper.sync_annotations(
                g_client, i_client, direction="ghidra-to-ida",
                apply=True, include_signatures=True,
            )
            self.assertEqual(1, res["results"]["applied_signatures"])
            self.assertEqual(
                "int decrypt_payload(char *buf, int len)",
                state.types_applied[0]["signature"],
            )

        # TargetDescriptor with MD5 + schema validation (CONTRACT_VERSION == 1)
        from tests.test_contract import validate, load_json  # noqa: E402
        schema = load_json("target-descriptor.schema.json")
        desc = TargetDescriptor.from_program_and_ida(
            {"executablePath": "/a/sample.exe", "imageBase": "10000000",
             "executableMD5": "aa" * 16, "language": "x86:LE:64:default"},
            {"path": "/other/dir/sample.exe", "base": "0x140000000", "md5": "AA" * 16},
        )
        self.assertTrue(desc.same_binary())
        self.assertTrue(desc.correlatable())
        self.assertEqual("md5", desc.identity()["match"])
        self.assertEqual([], validate(desc.as_dict(), schema, "descriptor"))

        bad_desc = TargetDescriptor.from_program_and_ida(
            {"executablePath": "/a/sample.exe", "imageBase": "10000000", "executableMD5": "aa" * 16},
            {"path": "/a/sample.exe", "base": "0x140000000", "md5": "cc" * 16},
        )
        self.assertFalse(bad_desc.same_binary())
        self.assertFalse(bad_desc.correlatable())

        # mcpconfig.ida_entry and CLI --with-ida
        off_entry, reason = mcpconfig.ida_entry({"enabled": False})
        self.assertIsNone(off_entry)
        self.assertIn("IDA", reason)

        doc = mcpconfig.build(
            include_debugger=False, include_ida=True,
            ida_settings={"enabled": True, "host": "127.0.0.1", "port": 13337},
        )
        self.assertEqual("http://127.0.0.1:13337/mcp", doc["mcpServers"]["ida-pro-mcp"]["url"])

        cli_res = CliRunner().invoke(
            cli, ["mcp-config", "--no-x64dbg", "--with-ida"],
            env={"GHYDRA_IDA": "1"},
        )
        self.assertEqual(0, cli_res.exit_code, cli_res.output)
        self.assertIn("ida-pro-mcp", cli_res.output)


class Phase3DiskExportTests(unittest.TestCase):
    def test_mcp_export_reuse_filtering_and_read(self):
        state = _FakeIDAState()
        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp, "GHYDRA_IDA": "1"}, clear=False):
                client = ida_helper.Client(port=srv.port)
                res1 = ida_helper.export_database(client)
                self.assertFalse(res1["reused"])
                self.assertEqual(2, res1["functions"])
                digest = res1["digest"]

                # Second call reuses complete cache without talking to server again.
                state.calls.clear()
                res2 = ida_helper.export_database(client)
                self.assertTrue(res2["reused"])
                self.assertEqual(digest, res2["digest"])
                self.assertEqual([], [c for c in state.calls if c["tool"] == "decompile"])

                # Filtered export covers requested subset, forces rebuild only on uncovered function.
                filt = ida_helper.export_database(client, functions=["sub_140001000"], force=True)
                self.assertFalse(filt["reused"])
                self.assertEqual(1, filt["functions"])
                self.assertTrue(ida_helper.export_database(client, functions=["sub_140001000"])["reused"])

                # Re-export unfiltered for complete reads + CLI tests.
                full = ida_helper.export_database(client, force=True)
                self.assertEqual(2, full["functions"])
                listed = ida_helper.list_exports()
                self.assertEqual(1, len(listed))
                self.assertEqual(digest, listed[0]["digest"])

                c_art = ida_helper.read_export(digest, "ida_custom_fn", artifact="c")
                self.assertIn("return 0", c_art["text"])
                asm_art = ida_helper.read_export(digest, "0x140001000", artifact="asm")
                self.assertIn("push rbp", asm_art["text"])
                idx_art = ida_helper.read_export(digest, artifact="index")
                self.assertEqual(2, idx_art["total"])
                readme_art = ida_helper.read_export(digest, artifact="readme")
                self.assertIn("IDA Export", readme_art["text"])

                with self.assertRaises(ida_helper.IDAError) as missing_fn:
                    ida_helper.read_export(digest, "nonexistent_symbol", artifact="c")
                self.assertEqual("IDA_NOT_FOUND", missing_fn.exception.code)

                runner = CliRunner()
                r_exp = runner.invoke(cli, ["--json", "ida", "export", "--ida-port", str(srv.port)])
                self.assertEqual(0, r_exp.exit_code, r_exp.output)
                self.assertTrue(json.loads(r_exp.output)["data"]["reused"])

                r_list = runner.invoke(cli, ["--json", "ida", "exports"])
                self.assertEqual(0, r_list.exit_code, r_list.output)
                self.assertEqual(1, json.loads(r_list.output)["data"]["count"])

                r_read = runner.invoke(cli, ["--json", "ida", "export-read", digest, "ida_custom_fn", "--artifact", "c"])
                self.assertEqual(0, r_read.exit_code, r_read.output)
                self.assertIn("main", json.loads(r_read.output)["data"]["text"])

    def test_idalib_backend_missing_and_mocked_subprocess(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = os.path.join(tmp, "sample.exe")
            Path(fake_bin).write_bytes(b"MZ")
            out_dir = os.path.join(tmp, "out")

            with mock.patch("subprocess.Popen", _make_fake_popen(returncode=12, stderr="MISSING_IDAPRO: No module named 'idapro'")):
                with self.assertRaises(ida_helper.IDAError) as miss:
                    ida_helper.export_database(backend="idalib", idb_path=fake_bin, output=out_dir)
                self.assertEqual("IDA_MISSING", miss.exception.code)

            def _ok_subproc(cmd, kwargs):
                dest = cmd[4]
                Path(dest, "sub_1000.c").write_text("int sub_1000(void) { return 1; }\n", encoding="utf-8")
                Path(dest, "sub_1000.asm").write_text("0x1000: ret\n", encoding="utf-8")
                Path(dest, "index.jsonl").write_text(
                    json.dumps({"addr": "0x1000", "name": "sub_1000", "slug": "sub_1000", "file_c": "sub_1000.c", "file_asm": "sub_1000.asm"}) + "\n",
                    encoding="utf-8",
                )

            with mock.patch("subprocess.Popen", _make_fake_popen(callback=_ok_subproc)):
                exp = ida_helper.export_database(backend="idalib", idb_path=fake_bin, output=out_dir)
            self.assertFalse(exp["reused"])
            self.assertEqual(1, exp["functions"])
            self.assertEqual("idalib", exp["backend"])
            c_read = ida_helper.read_export(out_dir, "sub_1000", artifact="c")
            self.assertIn("return 1", c_read["text"])

    def test_bridge_ida_export_tools_and_resources(self):
        import time

        state = _FakeIDAState()
        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp, "GHYDRA_IDA": "1"}, clear=False):
                start = bridge.ida_export_start.__wrapped__(ida_port=srv.port, job_id="ida-test-1")
                self.assertTrue(start["success"], start)
                digest = start["result"]["digest"]

                deadline = time.time() + 5.0
                status = start
                while status["result"]["status"] == "running" and time.time() < deadline:
                    time.sleep(0.05)
                    status = bridge.ida_export_status.__wrapped__(job_id="ida-test-1")
                self.assertEqual("done", status["result"]["status"])
                self.assertEqual(2, status["result"]["functions"])

                # Second call reuses complete cache immediately.
                reused = bridge.ida_export_start.__wrapped__(ida_port=srv.port, job_id="ida-test-2")
                self.assertTrue(reused["result"]["reused"])

                # Read artifact via bridge tool.
                read_c = bridge.ida_export_read.__wrapped__(digest, function="ida_custom_fn", artifact="c")
                self.assertTrue(read_c["success"], read_c)
                self.assertIn("return 0", read_c["result"]["text"])

                # Resources registered and readable.
                resource_uris = {str(r.uri) for r in bridge.mcp._resource_manager.list_resources()}
                templates = {str(t.uri_template) for t in bridge.mcp._resource_manager.list_templates()}
                self.assertIn("ida://exports", resource_uris)
                for tpl in (
                    "ida://export/{digest}/index.jsonl",
                    "ida://export/{digest}/README.md",
                    "ida://export/{digest}/{function}.c",
                    "ida://export/{digest}/{function}.asm",
                ):
                    self.assertIn(tpl, templates)

                manifest = json.loads(bridge.ida_exports_resource())
                self.assertEqual(1, manifest["count"])
                self.assertIn("sub_140001000", bridge.ida_export_index_resource(digest))
                self.assertIn("IDA Export", bridge.ida_export_readme_resource(digest))
                self.assertIn("return 0", bridge.ida_export_c_resource(digest, "ida_custom_fn"))
                self.assertIn("push rbp", bridge.ida_export_asm_resource(digest, "0x140001000"))

                with self.assertRaises(ValueError):
                    bridge.ida_export_index_resource("../bad")

                # Bridge ida_export_start(backend="idalib", ...) spawns idalib runner and marks job done.
                fake_bin = os.path.join(tmp, "sample.exe")
                Path(fake_bin).write_bytes(b"MZ")
                with mock.patch.object(bridge, "_ida_run_idalib_export", return_value=(3, 0)):
                    job_res = bridge.ida_export_start.__wrapped__(
                        backend="idalib", idb_path=fake_bin, job_id="ida-idalib-test"
                    )
                    self.assertTrue(job_res["success"], job_res)
                    deadline_ib = time.time() + 5.0
                    st = job_res
                    while st["result"]["status"] == "running" and time.time() < deadline_ib:
                        time.sleep(0.05)
                        st = bridge.ida_export_status.__wrapped__(job_id="ida-idalib-test")
                    self.assertEqual("done", st["result"]["status"])
                    self.assertEqual(3, st["result"]["functions"])

                # Direct _ida_run_idalib_export execution (covers Path(dest), .idalib_md5, README.md, .ghydra.json).
                idalib_dest = os.path.join(tmp, "idalib-direct")

                def _fake_idalib_subproc(cmd, kwargs):
                    os.makedirs(idalib_dest, exist_ok=True)
                    Path(os.path.join(idalib_dest, "main.c")).write_text("int main(void) { return 0; }\n", encoding="utf-8")
                    Path(os.path.join(idalib_dest, "index.jsonl")).write_text(
                        json.dumps({"addr": "0x140001000", "name": "main", "file_c": "main.c", "file_asm": None}) + "\n",
                        encoding="utf-8",
                    )
                    Path(os.path.join(idalib_dest, ".idalib_md5")).write_text("deadbeef" * 4, encoding="utf-8")

                with mock.patch.object(bridge.subprocess, "Popen", _make_fake_popen(callback=_fake_idalib_subproc)):
                    count_ok, count_fail = bridge._ida_run_idalib_export(fake_bin, idalib_dest, [], 10, False)
                self.assertEqual((1, 0), (count_ok, count_fail))
                self.assertTrue(os.path.isfile(os.path.join(idalib_dest, "README.md")))
                meta = json.loads(Path(os.path.join(idalib_dest, ".ghydra.json")).read_text(encoding="utf-8"))
                self.assertEqual("idalib", meta["backend"])
                self.assertEqual("deadbeef" * 4, meta["md5"])

    def test_live_v2_disasm_survey_call_coercion_and_index_rendering(self):
        from ghydra.formatters.table_formatter import TableFormatter
        from ghydra.x64dbg import restore_types

        # 1. Nested ida-pro-mcp v2 disasm payload (`asm.lines` list of dicts).
        nested_disasm = {
            "addr": "0x140001010",
            "asm": {
                "name": "pre_c_init",
                "start_ea": "0x140001010",
                "lines": [
                    {"addr": "140001010", "instruction": "sub rsp, 28h", "label": "pre_c_init"},
                    {"addr": "140001014", "instruction": "mov eax, 5A4Dh", "comment": "MZ"},
                ],
            },
        }
        lines = ida_helper.format_disasm_lines(nested_disasm)
        self.assertEqual(
            ["pre_c_init:", "0x140001010: sub rsp, 28h", "0x140001014: mov eax, 5A4Dh  ; MZ"],
            lines,
        )
        fmt = TableFormatter(use_colors=False)
        cli_dis = fmt.format_ida({"kind": "disasm", "data": nested_disasm})
        self.assertIn("IDA disassembly: 0x140001010 (pre_c_init)", cli_dis)
        self.assertIn("0x140001010: sub rsp, 28h", cli_dis)
        mcp_dis = bridge.format_ida_result({"success": True, "result": nested_disasm})
        self.assertIn("IDA disassembly: 0x140001010 (pre_c_init)", mcp_dis)
        self.assertIn("0x140001014: mov eax, 5A4Dh  ; MZ", mcp_dis)

        # 2. Survey statistics keys (`total_functions`, `total_strings`, `total_segments`).
        survey_out = fmt.format_ida({
            "kind": "survey",
            "data": {
                "metadata": {"module": "hostname.exe", "md5": "c288a50f2544a8436fdf330eba54141c"},
                "statistics": {"total_functions": 37, "total_strings": 100, "total_segments": 7},
                "entrypoints": [],
            },
        })
        self.assertIn("Functions: 37  Strings: 100  Segments: 7", survey_out)

        # 3. Schema-driven lazy coercion for `imports` with union/anyOf + int fields.
        anyof_schema = {
            "properties": {
                "offset": {"type": "integer"},
                "count": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
            }
        }
        self.assertEqual(
            {"offset": 0, "count": 10},
            restore_types(anyof_schema, {"offset": "0", "count": "10"}),
        )

        # 4. Lazy Client.call_tool schema fetch coerces `--arg` strings without prior list_tools(),
        #    and MCP export writes `.asm` files for nested `asm.lines` responses.
        state = _FakeIDAState()
        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            c = ida_helper.Client(port=srv.port)
            self.assertEqual({}, c._schemas)
            typed = c.call_tool("echo_typed", {"count": "5", "flag": "true"})
            self.assertEqual(5, typed["data"]["echo"]["count"])
            self.assertIs(True, typed["data"]["echo"]["flag"])

            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp}, clear=False), \
                    mock.patch.object(c, "disasm", return_value={"data": nested_disasm}):
                exp = ida_helper.export_database(c, backend="mcp", max_functions=1, include_disasm=True)
                idx = ida_helper.read_export(exp["dir"], artifact="index")
                self.assertTrue(idx["records"][0]["file_asm"])

        # 5. `_IDALIB_EXPORT_SCRIPT` deduplicates colliding slugs and index table keeps columns readable.
        self.assertIn("seen_slugs", ida_helper._IDALIB_EXPORT_SCRIPT)
        self.assertIn("retrieve_input_file_md5", ida_helper._IDALIB_EXPORT_SCRIPT)
        idx_out = fmt.format_ida({
            "kind": "export_read",
            "data": {
                "artifact": "index",
                "records": [{
                    "addr": "0x140001330",
                    "name": "?__CxxUnhandledExceptionFilter@@YAJPEAU_EXCEPTION_POINTERS@@@Z",
                    "file_c": "CxxUnhandledExceptionFilter__YAJPEAU_EXCEPTION_POINTERS___Z.c",
                    "file_asm": "CxxUnhandledExceptionFilter__YAJPEAU_EXCEPTION_POINTERS___Z.asm",
                }],
            },
        })
        self.assertIn("Address", idx_out)
        self.assertIn("Name", idx_out)
        self.assertIn("0x140001330", idx_out)
        self.assertIn("CxxUnhandledExce", idx_out)

    def test_sync_prototype_hydration_and_xrefs_header(self):
        from ghydra.formatters.table_formatter import TableFormatter

        state = _FakeIDAState()

        class _SyncGhidraClient:
            def __init__(self):
                self.patched = []

            def get(self, endpoint, params=None):
                if endpoint in ("program", "/program"):
                    return {"success": True, "result": {
                        "name": "sample.exe", "executablePath": state.input_path,
                        "executableMD5": state.md5, "imageBase": "0x10000000",
                    }}
                if endpoint == "functions":
                    return {"success": True, "result": [
                        {"address": "0x10001100", "name": "ida_custom_fn", "signature": ""},
                    ]}
                return {"success": True, "result": {}}

            def patch(self, endpoint, data):
                self.patched.append((endpoint, dict(data)))
                return {"success": True}

        with _ServerFixture(state) as srv:
            g_client = _SyncGhidraClient()
            i_client = ida_helper.Client(port=srv.port)
            # 1. Hydrates prototype via Client.export_funcs when list_funcs has no signature/prototype field.
            with mock.patch.object(
                i_client,
                "export_funcs",
                return_value={"data": {"format": "prototypes", "functions": [
                    {"name": "ida_custom_fn", "prototype": "int __fastcall ida_custom_fn(int a1)"},
                ]}},
            ):
                plan = ida_helper.sync_annotations(
                    g_client, i_client, direction="ida-to-ghidra", include_signatures=True, apply=False
                )
            self.assertEqual(1, len(plan["signatures"]))
            self.assertEqual("int __fastcall ida_custom_fn(int a1)", plan["signatures"][0]["signature"])

            # 2. Gracefully continues when export_funcs fails.
            with mock.patch.object(
                i_client,
                "export_funcs",
                side_effect=ida_helper.IDAError("export_funcs unavailable", code="IDA_ERROR"),
            ):
                plan_fallback = ida_helper.sync_annotations(
                    g_client, i_client, direction="ida-to-ghidra", include_signatures=True, apply=False
                )
            self.assertEqual([], plan_fallback["signatures"])

        # 3. `xrefs` formatter falls back to `resolved_addr` / `target` when `addr` is omitted.
        fmt = TableFormatter(use_colors=False)
        xrefs_out = fmt.format_ida({
            "kind": "xrefs",
            "data": {
                "resolved_addr": "0x140001010",
                "target": "pre_c_init",
                "data": [{"direction": "from", "type": "code", "addr": "0x140001014", "fn": {"name": "pre_c_init"}}],
            },
        })
        self.assertIn("IDA Cross-References (0x140001010)", xrefs_out)

    def test_mcp_batch_export_funcs_and_fallback(self):
        state = _FakeIDAState()
        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            client = ida_helper.Client(port=srv.port)
            batch_payload = {
                "data": {
                    "format": "json",
                    "functions": [
                        {
                            "addr": "0x140001100",
                            "name": "ida_custom_fn",
                            "code": "int ida_custom_fn(void) { return 42; }",
                            "asm": "ida_custom_fn (.text @ 0x140001100):\n140001100  ret",
                        },
                        {
                            "addr": "0x140001000",
                            "name": "sub_140001000",
                            "code": "void sub_140001000(void) {}",
                            "asm": "sub_140001000 (.text @ 0x140001000):\n140001000  nop",
                        },
                    ],
                }
            }
            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp}, clear=False), \
                    mock.patch.object(client, "export_funcs", return_value=batch_payload) as m_batch, \
                    mock.patch.object(client, "decompile", side_effect=AssertionError("should not decompile per-fn")):
                exp = ida_helper.export_database(client, backend="mcp", max_functions=10, include_disasm=True)
            self.assertEqual(1, m_batch.call_count)
            self.assertEqual(2, exp["functions"])
            self.assertEqual(0, exp["failed"])
            c_read = ida_helper.read_export(exp["dir"], "ida_custom_fn", artifact="c")
            self.assertIn("return 42", c_read["text"])
            asm_read = ida_helper.read_export(exp["dir"], "ida_custom_fn", artifact="asm")
            self.assertIn("140001100  ret", asm_read["text"])

            # Fallback to per-function decompile/disasm if export_funcs fails.
            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp}, clear=False), \
                    mock.patch.object(client, "export_funcs", side_effect=ida_helper.IDAError("unsupported")):
                exp2 = ida_helper.export_database(client, backend="mcp", max_functions=10, include_disasm=True, force=True)
            self.assertEqual(2, exp2["functions"])
            c_fallback = ida_helper.read_export(exp2["dir"], "ida_custom_fn", artifact="c")
            self.assertIn("return 0", c_fallback["text"])


class CodexReviewRegressionTests(unittest.TestCase):
    def test_hex_image_base_and_target_resolution(self):
        self.assertEqual(0x140000000, ida_helper.parse_address_int("140000000"))
        self.assertEqual(0x401000, ida_helper.parse_address_int("ram:00401000"))

        corr = ida_helper.correlate_target(
            {"name": "sample.exe", "executableMD5": "aa" * 16, "imageBase": "140000000"},
            {"path": "/bins/sample.exe", "md5": "aa" * 16, "base": "0x140000000"},
        )
        self.assertEqual("0x140000000", corr["ghidra_image_base"])
        self.assertEqual("0x0", corr["delta"])

        state = _FakeIDAState()
        with _ServerFixture(state) as srv, mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False):
            client = ida_helper.Client(port=srv.port)
            self.assertEqual("0x140001000", client._resolve_target_address("140001000"))
            self.assertEqual("0x140001000", bridge._ida_resolve_target(f"http://127.0.0.1:{srv.port}/mcp", "140001000", {"allow_remote": False, "allow_unsafe": False}))
            # Pure-letter symbol names still resolve via lookup_funcs rather than hex coercion.
            client._resolve_target_address("add")
            self.assertTrue(any(c["tool"] == "lookup_funcs" and c["args"].get("queries") == "add" for c in state.calls))

            with mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(
                        bridge,
                        "safe_get",
                        return_value={"success": True, "result": {
                            "name": "sample.exe", "executablePath": state.input_path,
                            "executableMD5": state.md5, "imageBase": "140000000",
                        }},
                    ):
                b_corr = bridge.ida_correlate.__wrapped__(ida_addr="0x140001234", ida_port=srv.port)
            self.assertTrue(b_corr["success"], b_corr)
            self.assertEqual("0x140000000", b_corr["result"]["ghidra_image_base"])
            self.assertEqual("0x0", b_corr["result"]["delta"])
            self.assertEqual("0x140001234", b_corr["result"]["translated_ghidra_address"])

    def test_sync_hydrates_comments_and_prototypes_before_planning(self):
        state = _FakeIDAState()

        class _DetailGhidraClient:
            def get(self, endpoint, params=None):
                if endpoint in ("program", "/program"):
                    return {"success": True, "result": {
                        "name": "sample.exe", "executablePath": state.input_path,
                        "executableMD5": state.md5, "imageBase": "10000000",
                    }}
                if endpoint == "functions":
                    # Listing omits comment & signature (FunctionSummaryDto shape).
                    return {"success": True, "result": [
                        {"address": "10001000", "name": "sub_10001000"},
                        {"address": "10001100", "name": "ida_custom_fn"},
                    ]}
                if endpoint == "functions/0x10001000":
                    return {"success": True, "result": {"address": "10001000", "comment": "from ghidra"}}
                if endpoint == "functions/0x10001100":
                    return {"success": True, "result": {"address": "10001100", "comment": "ghidra existing"}}
                return {"success": True, "result": {}}

        def _fake_disasm_tool(endpoint, tool_name, args=None, **kwargs):
            if tool_name == "server_health":
                return {"data": {"status": "ok", "input_path": state.input_path, "imagebase": state.imagebase}}
            if tool_name == "list_funcs":
                return {"data": [{"data": list(state.functions_list), "next_offset": None, "total": 2}]}
            if tool_name == "disasm":
                addr = (args or {}).get("addr", "")
                if addr == "0x140001100":
                    return {"data": {"addr": addr, "asm": {"lines": [{"addr": "140001100", "instruction": "ret", "comments": ["ida existing"]}]}}}
                return {"data": {"addr": addr, "asm": {"lines": [{"addr": "140001000", "instruction": "nop"}]}}}
            return {"data": {}}

        with _ServerFixture(state) as srv:
            g_client = _DetailGhidraClient()
            i_client = ida_helper.Client(port=srv.port)

            def _cli_disasm(target, **kwargs):
                addr = i_client._resolve_target_address(target)
                if addr == "0x140001100":
                    return {"data": {"addr": addr, "asm": {"lines": [{"addr": "140001100", "instruction": "ret", "comments": ["ida existing"]}]}}}
                return {"data": {"addr": addr, "asm": {"lines": [{"addr": "140001000", "instruction": "nop"}]}}}

            with mock.patch.object(i_client, "disasm", side_effect=_cli_disasm):
                plan = ida_helper.sync_annotations(
                    g_client, i_client, direction="ghidra-to-ida",
                    include_comments=True, overwrite_named=False, apply=False,
                )
            self.assertEqual(2, plan["matched_functions"])
            self.assertEqual(1, len(plan["comments"]))
            self.assertEqual("0x140001000", plan["comments"][0]["target_addr"])
            self.assertEqual("from ghidra", plan["comments"][0]["comment"])
            cmt_conflicts = [c for c in plan["conflicts"] if c["kind"] == "comment"]
            self.assertEqual(1, len(cmt_conflicts))
            self.assertEqual("ida existing", cmt_conflicts[0]["ida_comment"])

            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, params=None: g_client.get(ep, params)), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_fake_disasm_tool):
                b_plan = bridge.ida_sync.__wrapped__(
                    direction="ghidra-to-ida", include_comments=True,
                    overwrite_named=False, apply=False, ida_port=srv.port,
                )
            self.assertTrue(b_plan["success"], b_plan)
            self.assertEqual(1, len(b_plan["result"]["comments"]))
            self.assertEqual("from ghidra", b_plan["result"]["comments"][0]["comment"])
            b_conflicts = [c for c in b_plan["result"]["conflicts"] if c["kind"] == "comment"]
            self.assertEqual(1, len(b_conflicts))
            self.assertEqual("ida existing", b_conflicts[0]["ida_comment"])

    def test_named_export_provenance_and_utf8_subprocess(self):
        import time

        state_a = _FakeIDAState(module="a.exe", md5="11" * 16)
        state_b = _FakeIDAState(module="b.exe", md5="22" * 16)
        with tempfile.TemporaryDirectory() as tmp:
            named_dir = os.path.join(tmp, "shared-out")
            with _ServerFixture(state_a) as srv_a:
                client_a = ida_helper.Client(port=srv_a.port)
                res_a = ida_helper.export_database(client_a, output=named_dir)
                self.assertFalse(res_a["reused"])
                self.assertEqual("11" * 16, res_a["md5"])
                self.assertTrue(ida_helper.export_database(client_a, output=named_dir)["reused"])

            with _ServerFixture(state_b) as srv_b:
                client_b = ida_helper.Client(port=srv_b.port)
                res_b = ida_helper.export_database(client_b, output=named_dir)
                self.assertFalse(res_b["reused"])
                self.assertEqual("22" * 16, res_b["md5"])

            # idalib named directory rejects different binary AND rebuilt mtime, and decodes UTF-8.
            bin_a = os.path.join(tmp, "a.exe")
            bin_b = os.path.join(tmp, "b.exe")
            Path(bin_a).write_bytes(b"MZA")
            Path(bin_b).write_bytes(b"MZB")
            idalib_dir = os.path.join(tmp, "idalib-named")
            seen_kwargs = []

            def _fake_subproc(cmd, kwargs):
                seen_kwargs.append(dict(kwargs))
                dest = cmd[4]
                Path(dest, "fn.c").write_text("void fn(void) {}\n", encoding="utf-8")
                Path(dest, "fn.asm").write_text("0x1000: ret\n", encoding="utf-8")
                Path(dest, "index.jsonl").write_text(
                    json.dumps({"addr": "0x1000", "name": "fn", "slug": "fn", "file_c": "fn.c", "file_asm": "fn.asm"}) + "\n",
                    encoding="utf-8",
                )

            with mock.patch("subprocess.Popen", _make_fake_popen(callback=_fake_subproc)):
                r1 = ida_helper.export_database(backend="idalib", idb_path=bin_a, output=idalib_dir)
                self.assertFalse(r1["reused"])
                self.assertTrue(ida_helper.export_database(backend="idalib", idb_path=bin_a, output=idalib_dir)["reused"])
                # Different path -> not reused.
                self.assertFalse(ida_helper.export_database(backend="idalib", idb_path=bin_b, output=idalib_dir)["reused"])
                # Same path rebuilt (mtime bumped) -> not reused.
                r_re = ida_helper.export_database(backend="idalib", idb_path=bin_a, output=idalib_dir)
                self.assertFalse(r_re["reused"])
                os.utime(bin_a, (time.time() + 10.0, time.time() + 10.0))
                self.assertFalse(ida_helper.export_database(backend="idalib", idb_path=bin_a, output=idalib_dir)["reused"])

            for kw in seen_kwargs:
                self.assertEqual("utf-8", kw.get("encoding"))
                self.assertEqual("replace", kw.get("errors"))

            bridge_kwargs = []

            def _bridge_subproc(cmd, kwargs):
                bridge_kwargs.append(dict(kwargs))

            with mock.patch.object(bridge.subprocess, "Popen", _make_fake_popen(returncode=12, stderr="MISSING_IDAPRO: falha \u00e3", callback=_bridge_subproc)):
                with self.assertRaises(bridge._IdaFailure) as err:
                    bridge._ida_run_idalib_export(bin_a, os.path.join(tmp, "b-idalib"), [], 10, False)
                self.assertEqual("IDA_MISSING", err.exception.code)
            self.assertEqual("utf-8", bridge_kwargs[0].get("encoding"))
            self.assertEqual("replace", bridge_kwargs[0].get("errors"))

    def test_export_coverage_filter_before_limit_disasm_pagination_and_root(self):
        state = _FakeIDAState()
        state.functions_list = [
            {"addr": "0x140001000", "name": "first_fn", "size": "0x10"},
            {"addr": "0x140001100", "name": "second_fn", "size": "0x10"},
            {"addr": "0x140001200", "name": "late_target", "size": "0x10"},
        ]

        # 1. Coverage checks for max_functions & include_disasm on CLI and bridge.
        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp, "GHYDRA_IDA": "1"}, clear=False):
                client = ida_helper.Client(port=srv.port)
                exp_small = ida_helper.export_database(client, max_functions=1, include_disasm=False)
                self.assertFalse(exp_small["reused"])
                self.assertEqual(1, exp_small["functions"])
                # Requesting more functions must NOT reuse a max_functions=1 cache.
                exp_larger = ida_helper.export_database(client, max_functions=10, include_disasm=False)
                self.assertFalse(exp_larger["reused"])
                self.assertEqual(3, exp_larger["functions"])
                # Requesting include_disasm=True must NOT reuse an include_disasm=False cache.
                exp_asm = ida_helper.export_database(client, max_functions=10, include_disasm=True)
                self.assertFalse(exp_asm["reused"])
                # Complete unfiltered export with disasm IS reused even if larger max_functions is asked.
                self.assertTrue(ida_helper.export_database(client, max_functions=500, include_disasm=True)["reused"])

                # Filter BEFORE max_functions across paged list_funcs.
                pages = {
                    0: {"data": [state.functions_list[0]], "next_offset": 1, "total": 3},
                    1: {"data": [state.functions_list[1]], "next_offset": 2, "total": 3},
                    2: {"data": [state.functions_list[2]], "next_offset": None, "total": 3},
                }

                def _paged_functions(*, offset=0, count=100, filter_pattern="", fetch_full=False):
                    return {"data": pages.get(offset, {"data": [], "next_offset": None, "total": 3})}

                with mock.patch.object(client, "functions", side_effect=_paged_functions):
                    filt_exp = ida_helper.export_database(
                        client,
                        output=os.path.join(tmp, "filt-before-limit"),
                        functions=["late_target"],
                        max_functions=1,
                        include_disasm=False,
                    )
                self.assertEqual(1, filt_exp["functions"])
                self.assertEqual(["late_target"], filt_exp["names"])
                self.assertIn("exact_targets", ida_helper._IDALIB_EXPORT_SCRIPT)

                # Multi-page disasm fallback follows cursor.next before saving .asm.
                dis_pages = {
                    0: {"addr": "0x140001000", "asm": {"lines": [{"addr": "140001000", "instruction": "push rbp"}]}, "cursor": {"next": 1}},
                    1: {"addr": "0x140001000", "asm": {"lines": [{"addr": "140001001", "instruction": "ret"}]}, "cursor": {"done": True}},
                }

                def _paged_disasm(addr, *, max_instructions=200, offset=0, fetch_full=False):
                    return {"data": dis_pages[offset]}

                with mock.patch.object(client, "export_funcs", side_effect=ida_helper.IDAError("unavailable")), \
                        mock.patch.object(client, "disasm", side_effect=_paged_disasm):
                    asm_exp = ida_helper.export_database(
                        client, output=os.path.join(tmp, "paged-disasm"),
                        functions=["first_fn"], max_functions=1, include_disasm=True,
                    )
                asm_text = ida_helper.read_export(asm_exp["dir"], "first_fn", artifact="asm")["text"]
                self.assertIn("0x140001000: push rbp", asm_text)
                self.assertIn("0x140001001: ret", asm_text)

                # Bridge _ida_run_mcp_export filter-before-limit + paged disasm + ida_export_start coverage.
                b_dest = os.path.join(tmp, "bridge-paged")
                b_orig = bridge._ida_call_tool

                def _paged_bridge_tool(endpoint, tool_name, args=None, **kwargs):
                    if tool_name == "list_funcs":
                        off = (args or {}).get("queries", {}).get("offset", 0)
                        return {"data": pages.get(off, {"data": [], "next_offset": None, "total": 3})}
                    if tool_name == "export_funcs":
                        raise bridge._IdaFailure("unavailable", "IDA_ERROR")
                    if tool_name == "disasm":
                        off = (args or {}).get("offset", 0)
                        return {"data": dis_pages.get(off, {"asm": {"lines": []}, "cursor": {"done": True}})}
                    return b_orig(endpoint, tool_name, args, **kwargs)

                with mock.patch.object(bridge, "_ida_call_tool", side_effect=_paged_bridge_tool):
                    cnt, _ = bridge._ida_run_mcp_export(
                        f"http://127.0.0.1:{srv.port}/mcp",
                        {"allow_remote": False, "allow_unsafe": False},
                        b_dest, state.input_path, state.md5, ["late_target"], 1, True,
                    )
                self.assertEqual(1, cnt)
                b_asm = Path(b_dest, "late_target.asm").read_text(encoding="utf-8")
                self.assertIn("0x140001000: push rbp", b_asm)
                self.assertIn("0x140001001: ret", b_asm)

                # Bridge ida_export_start honors max_functions and include_disasm coverage on reuse.
                import time

                with tempfile.TemporaryDirectory() as tmp2, \
                        mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp2}, clear=False):
                    job1 = bridge.ida_export_start.__wrapped__(
                        max_functions=1, include_disasm=False, ida_port=srv.port, job_id="cov-1",
                    )
                    deadline = time.time() + 5.0
                    while job1["result"]["status"] == "running" and time.time() < deadline:
                        time.sleep(0.05)
                        job1 = bridge.ida_export_status.__wrapped__(job_id="cov-1")
                    self.assertEqual("done", job1["result"]["status"])
                    job2 = bridge.ida_export_start.__wrapped__(
                        max_functions=10, include_disasm=True, ida_port=srv.port, job_id="cov-2",
                    )
                    self.assertFalse(job2["result"]["reused"])
                    while job2["result"]["status"] == "running" and time.time() < deadline:
                        time.sleep(0.05)
                        job2 = bridge.ida_export_status.__wrapped__(job_id="cov-2")
                    self.assertEqual("done", job2["result"]["status"])
                    job3 = bridge.ida_export_start.__wrapped__(
                        max_functions=500, include_disasm=True, ida_port=srv.port, job_id="cov-3",
                    )
                    self.assertTrue(job3["result"]["reused"])

        # 2. CLI export_root() and bridge _ida_export_root() share ~/.ghydra/ida when GHYDRA_STATE_DIR is unset.
        clean_env = {k: v for k, v in os.environ.items() if k != "GHYDRA_STATE_DIR"}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            self.assertEqual(str(ida_helper.export_root()), bridge._ida_export_root())
            self.assertTrue(bridge._ida_export_root().endswith(os.path.join(".ghydra", "ida")))

    def test_bridge_full_path_verification_and_standalone_idalib_export(self):
        import ast
        import time

        # 1. Full normalized path verification refuses matching basenames in different dirs.
        state = _FakeIDAState(md5="")
        state.sha256 = ""
        state.input_path = "/b/foo.exe"
        with _ServerFixture(state) as srv, mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False):
            with mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(
                        bridge,
                        "safe_get",
                        return_value={"success": True, "result": {
                            "name": "foo.exe", "path": "/a/foo.exe", "imageBase": "140000000",
                        }},
                    ):
                corr_bad = bridge.ida_correlate.__wrapped__(ida_port=srv.port)
                self.assertFalse(corr_bad["success"])
                self.assertEqual("IDA_NOT_SAME_BINARY", corr_bad["error"]["code"])

                sync_bad = bridge.ida_sync.__wrapped__(apply=True, ida_port=srv.port)
                self.assertFalse(sync_bad["success"])
                self.assertEqual("IDA_NOT_SAME_BINARY", sync_bad["error"]["code"])

            # Accepts matching full paths via Ghidra's `path` field and Windows case-insensitivity.
            state.input_path = r"c:/bins/foo.exe"
            with mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(
                        bridge,
                        "safe_get",
                        return_value={"success": True, "result": {
                            "name": "foo.exe", "path": r"C:\Bins\Foo.exe", "imageBase": "140000000",
                        }},
                    ):
                corr_ok = bridge.ida_correlate.__wrapped__(ida_port=srv.port)
                self.assertTrue(corr_ok["success"], corr_ok)
                self.assertEqual("path", corr_ok["result"]["matched_by"])

        # 2. Standalone bridge contains ZERO `import ghydra` / `from ghydra` anywhere in its AST.
        bridge_src = Path(ROOT, "bridge_mcp_hydra.py").read_text(encoding="utf-8")
        tree = ast.parse(bridge_src)
        bad_imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "ghydra" or alias.name.startswith("ghydra."):
                        bad_imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "ghydra" or mod.startswith("ghydra."):
                    bad_imports.append(mod)
        self.assertEqual([], bad_imports)

        # 3. _ida_run_idalib_export works even with `ghydra` blocked in sys.modules.
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = os.path.join(tmp, "standalone.exe")
            Path(fake_bin).write_bytes(b"MZ")
            dest = os.path.join(tmp, "out")

            def _fake_standalone_subproc(cmd, kwargs):
                Path(dest, "fn.c").write_text("void fn(void) {}\n", encoding="utf-8")
                Path(dest, "fn.asm").write_text("0x1000: ret\n", encoding="utf-8")
                Path(dest, "index.jsonl").write_text(
                    json.dumps({"addr": "0x1000", "name": "fn", "slug": "fn", "file_c": "fn.c", "file_asm": "fn.asm"}) + "\n",
                    encoding="utf-8",
                )

            with mock.patch.dict(sys.modules, {"ghydra": None, "ghydra.ida": None}), \
                    mock.patch.object(bridge.subprocess, "Popen", _make_fake_popen(callback=_fake_standalone_subproc)):
                count, failed = bridge._ida_run_idalib_export(fake_bin, dest, [], 10, False)
            self.assertEqual((1, 0), (count, failed))
            self.assertIn("standalone.exe", Path(dest, "README.md").read_text(encoding="utf-8"))

    def test_bridge_concurrent_exports_and_sync_outcome_tally(self):
        import time

        # 1. Concurrent export writer is refused with IDA_BUSY and preserves the active writer's .streaming marker.
        state = _FakeIDAState()
        started = threading.Event()
        release = threading.Event()
        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp, "GHYDRA_IDA": "1"}, clear=False):
                def _slow_export(*args, **kwargs):
                    started.set()
                    release.wait(timeout=5.0)
                    return 2, 0

                with mock.patch.object(bridge, "_ida_run_mcp_export", side_effect=_slow_export):
                    job1 = bridge.ida_export_start.__wrapped__(ida_port=srv.port, job_id="conc-1")
                    self.assertTrue(job1["success"], job1)
                    self.assertTrue(started.wait(timeout=2.0))
                    job2 = bridge.ida_export_start.__wrapped__(
                        functions="ida_custom_fn", ida_port=srv.port, job_id="conc-2",
                    )
                    self.assertFalse(job2["success"])
                    self.assertEqual("IDA_BUSY", job2["error"]["code"])
                    marker = os.path.join(job1["result"]["dir"], ".streaming")
                    self.assertTrue(os.path.isfile(marker))
                    release.set()

                    deadline = time.time() + 5.0
                    st = job1
                    while st["result"]["status"] == "running" and time.time() < deadline:
                        time.sleep(0.05)
                        st = bridge.ida_export_status.__wrapped__(job_id="conc-1")
                    self.assertEqual("done", st["result"]["status"])
                    self.assertFalse(os.path.isfile(marker))

                # Pre-existing external .streaming marker also blocks both CLI and bridge with IDA_BUSY without unlinking it.
                digest_dir = os.path.join(
                    tmp,
                    "ida",
                    bridge._ida_export_digest(
                        state.input_path, md5=state.md5, idb_path=state.idb_path, image_base=state.imagebase
                    ),
                )
                os.makedirs(digest_dir, exist_ok=True)
                ext_marker = os.path.join(digest_dir, ".streaming")
                Path(ext_marker).write_text("external\n", encoding="utf-8")
                ext_res = bridge.ida_export_start.__wrapped__(force=True, ida_port=srv.port, job_id="conc-3")
                self.assertFalse(ext_res["success"])
                self.assertEqual("IDA_BUSY", ext_res["error"]["code"])
                self.assertTrue(os.path.isfile(ext_marker))

                client = ida_helper.Client(port=srv.port)
                with self.assertRaises(ida_helper.IDAError) as cli_busy:
                    ida_helper.export_database(client, force=True)
                self.assertEqual("IDA_BUSY", cli_busy.exception.code)
                self.assertTrue(os.path.isfile(ext_marker))

        # 2. bridge.ida_sync accurately counts per-item failures returned inside IDA RPC payloads.
        class _MixedOutcomeGhidra:
            def get(self, endpoint, params=None):
                if endpoint in ("program", "/program"):
                    return {"success": True, "result": {
                        "name": "sample.exe", "executablePath": state.input_path,
                        "executableMD5": state.md5, "imageBase": "10000000",
                    }}
                if endpoint == "functions":
                    return {"success": True, "result": [
                        {"address": "10001000", "name": "renamed_ok", "comment": "c1", "signature": "void renamed_ok(void)"},
                        {"address": "10001100", "name": "dup_collision", "comment": "", "signature": ""},
                    ]}
                return {"success": True, "result": {}}

        def _mixed_ida_tool(endpoint, tool_name, args=None, **kwargs):
            if tool_name == "server_health":
                return {"data": {"status": "ok", "input_path": state.input_path, "imagebase": state.imagebase}}
            if tool_name == "list_funcs":
                return {"data": [{"data": [
                    {"addr": "0x140001000", "name": "sub_140001000"},
                    {"addr": "0x140001100", "name": "sub_140001100"},
                ], "next_offset": None, "total": 2}]}
            if tool_name == "disasm":
                return {"data": {"asm": {"lines": [{"addr": (args or {}).get("addr", ""), "instruction": "nop"}]}}}
            if tool_name == "export_funcs":
                return {"data": {"format": "prototypes", "functions": [
                    {"addr": "0x140001000", "name": "sub_140001000", "prototype": ""},
                    {"addr": "0x140001100", "name": "sub_140001100", "prototype": ""},
                ]}}
            if tool_name == "rename":
                return {"data": {
                    "func": [
                        {"addr": "0x140001000", "new": "renamed_ok"},
                        {"addr": "0x140001100", "error": "Name 'dup_collision' already exists"},
                    ],
                    "summary": {"total": 2, "ok": 1, "failed": 1},
                }}
            if tool_name == "set_comments":
                return {"data": {"result": [{"addr": "0x140001000", "error": "Read-only segment"}]}}
            if tool_name == "set_type":
                return {"data": {"result": [{"addr": "0x140001000", "ok": False, "error": "Bad type"}]}}
            return {"data": {}}

        with _ServerFixture(state) as srv, \
                mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, params=None: _MixedOutcomeGhidra().get(ep, params)), \
                mock.patch.object(bridge, "_ida_call_tool", side_effect=_mixed_ida_tool):
            sync_res = bridge.ida_sync.__wrapped__(
                direction="ghidra-to-ida",
                include_comments=True,
                include_signatures=True,
                overwrite_named=False,
                apply=True,
                ida_port=srv.port,
            )
        self.assertTrue(sync_res["success"], sync_res)
        counts = sync_res["result"]["results"]
        self.assertEqual(1, counts["applied_renames"])
        self.assertEqual(0, counts["applied_comments"])
        self.assertEqual(0, counts["applied_signatures"])
        self.assertEqual(3, counts["failed"])

        # summary-only ok=0 must not fall back to len(batch).
        sum_out, sum_ok, sum_fail = ida_sync_core.tally_ida_mutations("rename", {"summary": {"ok": 0, "failed": 2}}, 2)
        self.assertEqual((0, 2), (sum_ok, sum_fail))
        self.assertEqual(1, len(sum_out))
        self.assertIs(False, sum_out[0].get("ok"))

    def test_bundle_invalidation_marker_ownership_dead_pid_and_slug_collisions(self):
        import time

        # 1. Re-exporting binary B into populated dir invalidates A's index/sidecar before writing B's artifacts.
        state_a = _FakeIDAState(module="a.exe", md5="11" * 16)
        state_a.functions_list = [{"addr": "0x140001000", "name": "main", "size": "0x10"}]
        state_b = _FakeIDAState(module="b.exe", md5="22" * 16)
        state_b.functions_list = [{"addr": "0x140001000", "name": "main", "size": "0x10"}]

        with tempfile.TemporaryDirectory() as tmp:
            shared_dir = os.path.join(tmp, "shared")
            with _ServerFixture(state_a) as srv_a:
                client_a = ida_helper.Client(port=srv_a.port)
                res_a = ida_helper.export_database(client_a, output=shared_dir, include_disasm=False)
                self.assertFalse(res_a["reused"])
                self.assertIn("return 0", ida_helper.read_export(shared_dir, "main", artifact="c")["text"])

            with _ServerFixture(state_b) as srv_b:
                client_b = ida_helper.Client(port=srv_b.port)

                def _partial_fail(addrs, *, fmt="json", fetch_full=True):
                    raise ida_helper.IDAError("no batch", code="IDA_ERROR")

                with mock.patch.object(client_b, "export_funcs", side_effect=_partial_fail), \
                        mock.patch.object(client_b, "decompile", return_value={"data": {"code": "int main(void) { return 2; }"}}), \
                        mock.patch.object(ida_helper, "_fetch_full_disasm_lines", side_effect=OSError("disk fail")):
                    with self.assertRaises(OSError):
                        ida_helper.export_database(client_b, output=shared_dir, include_disasm=True)

            # Old index & metadata were invalidated; export_state is None and A cannot falsely reuse B's file.
            self.assertIsNone(ida_helper.export_state(shared_dir))
            self.assertFalse(os.path.exists(os.path.join(shared_dir, ".streaming")))
            with _ServerFixture(state_a) as srv_a:
                client_a = ida_helper.Client(port=srv_a.port)
                res_a2 = ida_helper.export_database(client_a, output=shared_dir, include_disasm=False)
                self.assertFalse(res_a2["reused"])
                self.assertIn("return 0", ida_helper.read_export(shared_dir, "main", artifact="c")["text"])

            # Bridge _ida_run_mcp_export also invalidates old bundle metadata before overwriting.
            b_shared = os.path.join(tmp, "bridge-shared")
            with _ServerFixture(state_a) as srv_a:
                cnt, _ = bridge._ida_run_mcp_export(
                    f"http://127.0.0.1:{srv_a.port}/mcp",
                    {"allow_remote": False, "allow_unsafe": False},
                    b_shared, state_a.input_path, state_a.md5, [], 10, False,
                )
                self.assertEqual(1, cnt)
            self.assertIsNotNone(bridge._ida_export_state(b_shared))
            with mock.patch.object(bridge, "_ida_collect_mcp_export_functions", side_effect=lambda *a: (state_b.functions_list, 1, True)), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    bridge._ida_run_mcp_export(
                        "http://127.0.0.1:1/mcp",
                        {"allow_remote": False, "allow_unsafe": False},
                        b_shared, state_b.input_path, state_b.md5, [], 10, False,
                    )
            self.assertIsNone(bridge._ida_export_state(b_shared))

        # 2. Single-owner + token-verified marker cleanup: runner with marker_claimed=True never deletes caller's marker.
        with tempfile.TemporaryDirectory() as tmp:
            claim_dir = os.path.join(tmp, "claim")
            marker, tok_a = bridge._ida_claim_export_marker(claim_dir, "job-a")
            with _ServerFixture(state_a) as srv_a:
                bridge._ida_run_mcp_export(
                    f"http://127.0.0.1:{srv_a.port}/mcp",
                    {"allow_remote": False, "allow_unsafe": False},
                    claim_dir, state_a.input_path, state_a.md5, [], 10, False,
                    marker_claimed=True,
                )
            self.assertTrue(os.path.isfile(marker))
            # A wrong token cannot release the active owner's marker; only tok_a releases it.
            bridge._ida_release_export_marker(marker, "wrong-token")
            self.assertTrue(os.path.isfile(marker))
            bridge._ida_release_export_marker(marker, tok_a)
            self.assertFalse(os.path.isfile(marker))

        # 3. Dead-PID orphaned .streaming claim is recovered automatically while live PID stays blocked.
        with tempfile.TemporaryDirectory() as tmp:
            stale_cli_dir = Path(tmp, "stale-cli")
            stale_cli_dir.mkdir(parents=True, exist_ok=True)
            stale_marker = stale_cli_dir / ".streaming"
            stale_marker.write_text(json.dumps({"pid": 999998, "token": "dead", "started_at": 1.0}), encoding="utf-8")

            with _ServerFixture(state_a) as srv_a:
                client_a = ida_helper.Client(port=srv_a.port)
                with mock.patch.object(ida_helper, "_pid_alive", return_value=True):
                    with self.assertRaises(ida_helper.IDAError) as live_err:
                        ida_helper.export_database(client_a, output=str(stale_cli_dir))
                    self.assertEqual("IDA_BUSY", live_err.exception.code)
                    self.assertTrue(stale_marker.is_file())

                with mock.patch.object(ida_helper, "_pid_alive", return_value=False):
                    recovered = ida_helper.export_database(client_a, output=str(stale_cli_dir), include_disasm=False)
                self.assertEqual(1, recovered["functions"])
                self.assertFalse(stale_marker.is_file())

            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp, "GHYDRA_IDA": "1"}, clear=False), \
                    _ServerFixture(state_a) as srv_a:
                b_digest = bridge._ida_export_digest(
                    state_a.input_path, md5=state_a.md5, idb_path=state_a.idb_path, image_base=state_a.imagebase
                )
                b_dir = Path(tmp, "ida", b_digest)
                b_dir.mkdir(parents=True, exist_ok=True)
                b_marker = b_dir / ".streaming"
                b_marker.write_text(json.dumps({"pid": 999997, "token": "dead", "started_at": 1.0}), encoding="utf-8")

                with mock.patch.object(bridge, "_ida_pid_alive", return_value=False):
                    job = bridge.ida_export_start.__wrapped__(
                        include_disasm=False, force=True, ida_port=srv_a.port, job_id="reclaim-1",
                    )
                self.assertTrue(job["success"], job)
                deadline = time.time() + 5.0
                st = job
                while st["result"]["status"] == "running" and time.time() < deadline:
                    time.sleep(0.05)
                    st = bridge.ida_export_status.__wrapped__(job_id="reclaim-1")
                self.assertEqual("done", st["result"]["status"])
                self.assertFalse(b_marker.is_file())

        # 4. Slug collision recheck prevents third function `foo_4` from overwriting `foo_4_02` / `foo_4_1`.
        seen_unit = set()
        self.assertEqual("foo_4", ida_sync_core.allocate_unique_slug("foo@4", "0x1", seen_unit))
        self.assertEqual("foo_4_02", ida_sync_core.allocate_unique_slug("foo_4_02", "0x2", seen_unit))
        self.assertEqual("foo_4_1", ida_sync_core.allocate_unique_slug("foo_4", "0x2", seen_unit))
        self.assertEqual("foo_4_2", ida_sync_core.allocate_unique_slug("foo_4", "0x2", seen_unit))
        self.assertIn("while slug.lower() in seen_slugs:", ida_sync_core.IDALIB_EXPORT_SCRIPT)

        colliding_state = _FakeIDAState(module="col.exe", md5="33" * 16)
        colliding_state.functions_list = [
            {"addr": "0x1", "name": "foo@4", "size": "0x10"},
            {"addr": "0x2", "name": "foo_4_02", "size": "0x10"},
            {"addr": "0x2", "name": "foo_4", "size": "0x10"},
        ]
        with _ServerFixture(colliding_state) as srv_c, tempfile.TemporaryDirectory() as tmp:
            b_col = os.path.join(tmp, "b-col")
            with mock.patch.object(bridge, "_ida_collect_mcp_export_functions", return_value=(colliding_state.functions_list, 3, True)), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=[
                        {"data": {"functions": [
                            {"addr": "0x1", "code": "void fn1(void) {}"},
                            {"addr": "0x2", "code": "void fn2(void) {}"},
                        ]}},
                    ]):
                cnt_c, _ = bridge._ida_run_mcp_export(
                    f"http://127.0.0.1:{srv_c.port}/mcp",
                    {"allow_remote": False, "allow_unsafe": False},
                    b_col, colliding_state.input_path, colliding_state.md5, [], 10, False,
                )
            self.assertEqual(3, cnt_c)
            b_recs = bridge._ida_index_records(b_col)
            self.assertEqual(3, len({r["file_c"] for r in b_recs}))

            cli_col = os.path.join(tmp, "cli-col")
            client_c = ida_helper.Client(port=srv_c.port)
            with mock.patch.object(ida_helper, "_collect_mcp_export_functions", return_value=(colliding_state.functions_list, 3, True)):
                cli_res = ida_helper.export_database(client_c, output=cli_col, include_disasm=False)
            self.assertEqual(3, cli_res["functions"])
            c_recs = ida_helper.index_records(cli_col)
            self.assertEqual(3, len({r["file_c"] for r in c_recs}))

    def test_round4_fail_closed_hydration_serialized_takeover_and_exact_lookup(self):
        import threading

        # 1. Fail closed when destination annotation hydration fails (CLI + bridge, both directions).
        state = _FakeIDAState()

        class _FailHydrateGhidra:
            def __init__(self, *, fail_detail=False):
                self.fail_detail = fail_detail
                self.patched = []

            def get(self, endpoint, params=None):
                if endpoint in ("program", "/program"):
                    return {"success": True, "result": {
                        "name": "sample.exe", "executablePath": state.input_path,
                        "executableMD5": state.md5, "imageBase": "0x10000000",
                    }}
                if endpoint == "functions":
                    if self.fail_detail:
                        return {"success": True, "result": [
                            {"address": "0x10001000", "name": "sub_10001000"},
                        ]}
                    return {"success": True, "result": [
                        {
                            "address": "0x10001000",
                            "name": "decrypt_payload",
                            "comment": "ghidra comment",
                            "signature": "int decrypt_payload(int a1)",
                        },
                    ]}
                if endpoint == "functions/0x10001000" and self.fail_detail:
                    return {"success": False, "error": "Ghidra busy"}
                return {"success": True, "result": {}}

            def patch(self, endpoint, data):
                self.patched.append((endpoint, dict(data)))
                return {"success": True}

        with _ServerFixture(state) as srv:
            g_to_ida = _FailHydrateGhidra(fail_detail=False)
            i_client = ida_helper.Client(port=srv.port)
            with mock.patch.object(i_client, "disasm", side_effect=ida_helper.IDAError("busy", code="IDA_BUSY")), \
                    mock.patch.object(i_client, "export_funcs", side_effect=ida_helper.IDAError("timeout", code="IDA_TIMEOUT")):
                res_g2i = ida_helper.sync_annotations(
                    g_to_ida, i_client, direction="ghidra-to-ida",
                    include_comments=True, include_signatures=True,
                    overwrite_named=False, apply=True,
                )
            self.assertEqual([], res_g2i["comments"])
            self.assertEqual([], res_g2i["signatures"])
            self.assertEqual(0, res_g2i["results"]["applied_comments"])
            self.assertEqual(0, res_g2i["results"]["applied_signatures"])
            self.assertEqual([], state.comments_applied)
            self.assertEqual([], state.types_applied)
            self.assertEqual(
                {"comment", "signature"},
                {c["kind"] for c in res_g2i["conflicts"] if c.get("reason") == "destination_unhydrated"},
            )

            g_from_ida = _FailHydrateGhidra(fail_detail=True)
            with mock.patch.object(
                i_client, "disasm",
                return_value={"data": {"addr": "0x140001000", "asm": {"lines": [{"comments": ["ida note"]}]}}},
            ), mock.patch.object(
                i_client, "export_funcs",
                return_value={"data": {"functions": [{"addr": "0x140001000", "name": "ida_renamed", "prototype": "int fn(void)"}]}},
            ):
                res_i2g = ida_helper.sync_annotations(
                    g_from_ida, i_client, direction="ida-to-ghidra",
                    include_comments=True, include_signatures=True,
                    overwrite_named=False, apply=True,
                )
            self.assertEqual([], res_i2g["comments"])
            self.assertEqual([], res_i2g["signatures"])
            self.assertEqual(
                {"comment", "signature"},
                {c["kind"] for c in res_i2g["conflicts"] if c.get("reason") == "destination_unhydrated"},
            )
            self.assertFalse(any("comment" in d or "signature" in d for _, d in g_from_ida.patched))

            def _bridge_tool_g2i(endpoint, tool_name, args=None, **kwargs):
                if tool_name == "server_health":
                    return {"data": {"status": "ok", "input_path": state.input_path, "imagebase": state.imagebase}}
                if tool_name == "list_funcs":
                    return {"data": [{"data": [state.functions_list[0]], "next_offset": None, "total": 1}]}
                if tool_name == "disasm":
                    raise bridge._IdaFailure("busy", "IDA_BUSY")
                if tool_name == "export_funcs":
                    raise bridge._IdaFailure("timeout", "IDA_TIMEOUT")
                if tool_name == "rename":
                    return {"data": {"ok": 1, "failed": 0}}
                raise AssertionError(f"unexpected IDA write {tool_name}: {args}")

            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, params=None: g_to_ida.get(ep, params)), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_bridge_tool_g2i), \
                    mock.patch.object(bridge, "_ida_read_resource", return_value={"md5": state.md5, "base": state.imagebase}):
                b_g2i = bridge.ida_sync.__wrapped__(
                    direction="ghidra-to-ida", include_comments=True, include_signatures=True,
                    overwrite_named=False, apply=True, ida_port=srv.port,
                )
            self.assertTrue(b_g2i["success"], b_g2i)
            self.assertEqual([], b_g2i["result"]["comments"])
            self.assertEqual([], b_g2i["result"]["signatures"])
            self.assertEqual(
                {"comment", "signature"},
                {c["kind"] for c in b_g2i["result"]["conflicts"] if c.get("reason") == "destination_unhydrated"},
            )

            patched_bridge = []

            def _bridge_tool_i2g(endpoint, tool_name, args=None, **kwargs):
                if tool_name == "server_health":
                    return {"data": {"status": "ok", "input_path": state.input_path, "imagebase": state.imagebase}}
                if tool_name == "list_funcs":
                    return {"data": [{"data": [{"addr": "0x140001000", "name": "ida_renamed", "size": "0x10"}], "next_offset": None, "total": 1}]}
                if tool_name == "disasm":
                    return {"data": {"addr": "0x140001000", "asm": {"lines": [{"comments": ["ida note"]}]}}}
                if tool_name == "export_funcs":
                    return {"data": {"functions": [{"addr": "0x140001000", "name": "ida_renamed", "prototype": "int fn(void)"}]}}
                return {"data": {}}

            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, params=None: g_from_ida.get(ep, params)), \
                    mock.patch.object(bridge, "safe_patch", side_effect=lambda p, ep, data: patched_bridge.append((ep, dict(data))) or {"success": True}), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_bridge_tool_i2g), \
                    mock.patch.object(bridge, "_ida_read_resource", return_value={"md5": state.md5, "base": state.imagebase}):
                b_i2g = bridge.ida_sync.__wrapped__(
                    direction="ida-to-ghidra", include_comments=True, include_signatures=True,
                    overwrite_named=False, apply=True, ida_port=srv.port,
                )
            self.assertTrue(b_i2g["success"], b_i2g)
            self.assertEqual([], b_i2g["result"]["comments"])
            self.assertEqual([], b_i2g["result"]["signatures"])
            self.assertEqual(
                {"comment", "signature"},
                {c["kind"] for c in b_i2g["result"]["conflicts"] if c.get("reason") == "destination_unhydrated"},
            )
            self.assertFalse(any("comment" in d or "signature" in d for _, d in patched_bridge))

        # 2. Stale-marker takeover is serialized across concurrent CLI/bridge claimants.
        with tempfile.TemporaryDirectory() as tmp:
            claim_dir = Path(tmp, "race")
            claim_dir.mkdir(parents=True, exist_ok=True)
            marker_path = claim_dir / ".streaming"
            with mock.patch.object(ida_helper, "_pid_alive", side_effect=lambda p: p != 999996), \
                    mock.patch.object(bridge, "_ida_pid_alive", side_effect=lambda p: p != 999996):
                for idx in range(5):
                    marker_path.write_text(
                        json.dumps({"pid": 999996, "token": f"dead-{idx}", "started_at": 1.0}),
                        encoding="utf-8",
                    )
                    barrier = threading.Barrier(2)
                    winners = []
                    busy_errors = []
                    lock = threading.Lock()

                    def _cli_claim():
                        barrier.wait()
                        try:
                            m, tok = ida_helper._claim_export_marker(claim_dir)
                            with lock:
                                winners.append(("cli", m, tok))
                        except ida_helper.IDAError as exc:
                            with lock:
                                busy_errors.append(exc.code)

                    def _bridge_claim():
                        barrier.wait()
                        try:
                            m, tok = bridge._ida_claim_export_marker(str(claim_dir), f"job-{idx}")
                            with lock:
                                winners.append(("bridge", m, tok))
                        except bridge._IdaFailure as exc:
                            with lock:
                                busy_errors.append(exc.code)

                    t1 = threading.Thread(target=_cli_claim)
                    t2 = threading.Thread(target=_bridge_claim)
                    t1.start()
                    t2.start()
                    t1.join(timeout=5.0)
                    t2.join(timeout=5.0)
                    self.assertEqual(1, len(winners), (winners, busy_errors))
                    self.assertEqual(["IDA_BUSY"], busy_errors)
                    kind, m, tok = winners[0]
                    on_disk = json.loads(marker_path.read_text(encoding="utf-8"))
                    self.assertEqual(tok, on_disk["token"])
                    if kind == "cli":
                        ida_helper._release_export_marker(m, tok)
                    else:
                        bridge._ida_release_export_marker(m, tok)
                    self.assertFalse(marker_path.exists())

        # 3. Exact name/address matches win over earlier case-insensitive matches.
        digest = "ab" * 6
        with tempfile.TemporaryDirectory() as tmp:
            exp_dir = Path(tmp, "ida", digest)
            exp_dir.mkdir(parents=True, exist_ok=True)
            (exp_dir / "foo.c").write_text("int foo(void) { return 1; }\n", encoding="utf-8")
            (exp_dir / "Foo_02.c").write_text("int Foo(void) { return 2; }\n", encoding="utf-8")
            (exp_dir / "Bar.c").write_text("int Bar(void) { return 3; }\n", encoding="utf-8")
            (exp_dir / "index.jsonl").write_text(
                "\n".join([
                    json.dumps({"addr": "0x1", "name": "foo", "file_c": "foo.c", "file_asm": None}),
                    json.dumps({"addr": "0x2", "name": "Foo", "file_c": "Foo_02.c", "file_asm": None}),
                    json.dumps({"addr": "0x3", "name": "Bar", "file_c": "Bar.c", "file_asm": None}),
                ]) + "\n",
                encoding="utf-8",
            )
            (exp_dir / ".ghydra.json").write_text(
                json.dumps({"binary": "/bins/case.exe", "md5": "44" * 16, "complete": True, "count": 3}),
                encoding="utf-8",
            )

            self.assertIn("return 2", ida_helper.read_export(str(exp_dir), "Foo", artifact="c")["text"])
            self.assertIn("return 1", ida_helper.read_export(str(exp_dir), "foo", artifact="c")["text"])
            self.assertIn("return 2", ida_helper.read_export(str(exp_dir), "0x2", artifact="c")["text"])
            self.assertIn("return 3", ida_helper.read_export(str(exp_dir), "bar", artifact="c")["text"])
            with self.assertRaises(ida_helper.IDAError) as amb_cli:
                ida_helper.read_export(str(exp_dir), "FOO", artifact="c")
            self.assertEqual("IDA_ERROR", amb_cli.exception.code)

            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp}, clear=False):
                self.assertIn("return 2", bridge.ida_export_read.__wrapped__(digest, "Foo", artifact="c")["result"]["text"])
                self.assertIn("return 1", bridge.ida_export_read.__wrapped__(digest, "foo", artifact="c")["result"]["text"])
                self.assertIn("return 2", bridge.ida_export_read.__wrapped__(digest, "0x2", artifact="c")["result"]["text"])
                self.assertIn("return 3", bridge.ida_export_read.__wrapped__(digest, "bar", artifact="c")["result"]["text"])
                amb_bridge = bridge.ida_export_read.__wrapped__(digest, "FOO", artifact="c")
                self.assertFalse(amb_bridge["success"])
                self.assertEqual("IDA_ERROR", amb_bridge["error"]["code"])

                self.assertIn("return 2", bridge.ida_export_c_resource(digest, "Foo"))
                self.assertIn("return 1", bridge.ida_export_c_resource(digest, "foo"))
                self.assertIn("return 3", bridge.ida_export_c_resource(digest, "bar"))
                with self.assertRaises(ValueError):
                    bridge.ida_export_c_resource(digest, "FOO")

    def test_round5_complete_list_pages_bounded_stems_and_ipv6_urls(self):
        # 1. Fetch overflow list_funcs pages via fetch_full=True, or fail closed on unresolved truncation.
        state = _FakeIDAState(module="trunc.exe", md5="55" * 16)
        state.functions_list = [
            {"addr": "0x140001000", "name": "fn_one", "size": "0x10"},
            {"addr": "0x140001020", "name": "fn_two", "size": "0x10"},
            {"addr": "0x140001040", "name": "fn_three", "size": "0x10"},
        ]
        state.list_funcs_response = {
            "structuredContent": {"result": [{"data": [state.functions_list[0]], "next_offset": None, "total": 3}]},
            "isError": False,
            "_meta": {"ida_mcp": {"output_truncated": True, "total_chars": 80000, "download_url": "/output/full-123.json"}},
        }
        state.overflow_payload = {"result": [{"data": list(state.functions_list), "next_offset": None, "total": 3}]}

        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            cli_out = os.path.join(tmp, "cli-trunc")
            client = ida_helper.Client(port=srv.port)
            res = ida_helper.export_database(client, output=cli_out, max_functions=3, include_disasm=False)
            self.assertEqual(3, res["functions"])
            self.assertEqual(3, len(ida_helper.index_records(cli_out)))

            b_out = os.path.join(tmp, "bridge-trunc")
            b_cnt, _ = bridge._ida_run_mcp_export(
                f"http://127.0.0.1:{srv.port}/mcp",
                {"allow_remote": False, "allow_unsafe": False},
                b_out, state.input_path, state.md5, [], 3, False,
            )
            self.assertEqual(3, b_cnt)
            self.assertEqual(3, len(bridge._ida_index_records(b_out)))

            # Unresolved truncation (no download_url) must raise IDA_TRUNCATED rather than caching 1/3 functions.
            state.list_funcs_response = {
                "structuredContent": {"result": [{"data": [state.functions_list[0]], "next_offset": None, "total": 3}]},
                "isError": False,
                "_meta": {"ida_mcp": {"output_truncated": True, "total_chars": 80000}},
            }
            cli_bad = os.path.join(tmp, "cli-trunc-bad")
            with self.assertRaises(ida_helper.IDAError) as cli_exc:
                ida_helper.export_database(client, output=cli_bad, max_functions=3, include_disasm=False)
            self.assertEqual("IDA_TRUNCATED", cli_exc.exception.code)
            self.assertIsNone(ida_helper.export_state(cli_bad))

            b_bad = os.path.join(tmp, "bridge-trunc-bad")
            with self.assertRaises(bridge._IdaFailure) as b_exc:
                bridge._ida_run_mcp_export(
                    f"http://127.0.0.1:{srv.port}/mcp",
                    {"allow_remote": False, "allow_unsafe": False},
                    b_bad, state.input_path, state.md5, [], 3, False,
                )
            self.assertEqual("IDA_TRUNCATED", b_exc.exception.code)

        # 2. Export filename stems for 303-char symbols are bounded cleanly while retaining original names.
        long_a = "Z" * 303
        long_b = ("Z" * 302) + "Y"
        long_state = _FakeIDAState(module="long.exe", md5="66" * 16)
        long_state.functions_list = [
            {"addr": "0x1", "name": long_a, "size": "0x10"},
            {"addr": "0x2", "name": long_a, "size": "0x10"},
            {"addr": "0x3", "name": long_b, "size": "0x10"},
        ]
        self.assertIn("max_stem = 120", ida_sync_core.IDALIB_EXPORT_SCRIPT)
        self.assertIn("hashlib.sha256", ida_sync_core.IDALIB_EXPORT_SCRIPT)

        with _ServerFixture(long_state) as srv_l, tempfile.TemporaryDirectory() as tmp:
            cli_long = os.path.join(tmp, "cli-long")
            cli_l = ida_helper.Client(port=srv_l.port)
            res_l = ida_helper.export_database(cli_l, output=cli_long, include_disasm=True)
            self.assertEqual(3, res_l["functions"])
            c_recs = ida_helper.index_records(cli_long)
            self.assertEqual(3, len({r["file_c"] for r in c_recs}))
            self.assertEqual(3, len({r["file_asm"] for r in c_recs}))
            for rec in c_recs:
                self.assertLessEqual(len(rec["slug"]), ida_sync_core.MAX_EXPORT_STEM_LEN)
                self.assertLessEqual(len(rec["file_c"]), ida_sync_core.MAX_EXPORT_STEM_LEN + 2)
                self.assertLessEqual(len(rec["file_asm"]), ida_sync_core.MAX_EXPORT_STEM_LEN + 4)
                self.assertTrue((Path(cli_long) / rec["file_c"]).is_file())
                self.assertTrue((Path(cli_long) / rec["file_asm"]).is_file())
            self.assertEqual(long_b, c_recs[2]["name"])
            self.assertIn("return 0", ida_helper.read_export(cli_long, long_b, artifact="c")["text"])

            b_long = os.path.join(tmp, "bridge-long")
            b_cnt_l, _ = bridge._ida_run_mcp_export(
                f"http://127.0.0.1:{srv_l.port}/mcp",
                {"allow_remote": False, "allow_unsafe": False},
                b_long, long_state.input_path, long_state.md5, [], 10, True,
            )
            self.assertEqual(3, b_cnt_l)
            b_recs = bridge._ida_index_records(b_long)
            self.assertEqual(3, len({r["file_c"] for r in b_recs}))
            for rec in b_recs:
                self.assertLessEqual(len(rec["slug"]), ida_sync_core.MAX_EXPORT_STEM_LEN)
                self.assertTrue((Path(b_long) / rec["file_c"]).is_file())
                self.assertTrue((Path(b_long) / rec["file_asm"]).is_file())
            self.assertEqual(long_b, b_recs[2]["name"])

        # 3. IPv6 host literals are bracketed whenever building endpoint URLs.
        self.assertEqual("http://[::1]:13337/mcp", ida_helper.Client(host="::1", port=13337).endpoint)
        self.assertEqual("http://[::1]:13337/mcp", ida_helper.Client(host="::", port=13337).endpoint)
        self.assertEqual("http://[::1]:13337/mcp", ida_helper.Client(host="[::1]", port=13337).endpoint)
        cfg_entry, cfg_reason = mcpconfig.ida_entry({"enabled": True, "host": "::1", "port": 13337})
        self.assertIsNone(cfg_reason)
        self.assertEqual({"type": "http", "url": "http://[::1]:13337/mcp"}, cfg_entry)

        with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1", "GHYDRA_IDA_HOST": "::1"}, clear=False), \
                mock.patch.object(bridge, "KUNA_CONFIG_FILE", "/nonexistent-config.json"):
            ep, _ = bridge._ida_select_endpoint(ida_port=13337)
            self.assertEqual("http://[::1]:13337/mcp", ep)

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "instance_1.json").write_text(
                json.dumps({"host": "::", "port": 13337, "binary": "/bins/ipv6.exe"}),
                encoding="utf-8",
            )
            seen_urls = []

            def _fake_health(ep, tool_name, args=None, **kwargs):
                seen_urls.append(ep)
                return {"data": {"status": "ok"}}

            with mock.patch.dict(os.environ, {"GHYDRA_IDA_INSTANCES_DIR": tmp}, clear=False), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_fake_health):
                found = bridge._ida_discover_instances()
            self.assertEqual(["http://[::1]:13337/mcp"], seen_urls)
            self.assertEqual(1, len(found))
            self.assertEqual("http://[::1]:13337/mcp", found[0]["endpoint"])

    def test_round6_artifact_truncation_exact_filtered_export_and_windows_reserved_stems(self):
        # 1. Reject unresolved truncation in exported function artifacts (fallback & hard error).
        state = _FakeIDAState(module="trunc_art.exe", md5="77" * 16)
        state.functions_list = [{"addr": "0x140001000", "name": "main", "size": "0x10"}]

        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            client = ida_helper.Client(port=srv.port)

            # Case A: truncated batch export_funcs is discarded in favor of complete per-function decompile.
            cli_a = os.path.join(tmp, "cli-trunc-fallback")
            with mock.patch.object(
                client, "export_funcs",
                return_value={"data": {"functions": [{"addr": "0x140001000", "code": "/* partial */"}]}, "truncated": True},
            ), mock.patch.object(
                client, "decompile",
                return_value={"data": {"code": "int main(void) { return 42; }"}, "truncated": False},
            ):
                res_a = ida_helper.export_database(client, output=cli_a, include_disasm=False)
            self.assertEqual(0, res_a["failed"])
            c_txt = ida_helper.read_export(cli_a, "main", artifact="c")["text"]
            self.assertIn("return 42", c_txt)
            self.assertNotIn("partial", c_txt)

            b_a = os.path.join(tmp, "b-trunc-fallback")
            b_orig = bridge._ida_call_tool

            def _b_fallback(ep, tool, args=None, **kwargs):
                if tool == "export_funcs":
                    return {"data": {"functions": [{"addr": "0x140001000", "code": "/* partial */"}]}, "truncated": True}
                if tool == "decompile":
                    return {"data": {"code": "int main(void) { return 42; }"}, "truncated": False}
                return b_orig(ep, tool, args, **kwargs)

            with mock.patch.object(bridge, "_ida_call_tool", side_effect=_b_fallback):
                cnt_ba, fail_ba = bridge._ida_run_mcp_export(
                    f"http://127.0.0.1:{srv.port}/mcp",
                    {"allow_remote": False, "allow_unsafe": False},
                    b_a, state.input_path, state.md5, [], 10, False,
                )
            self.assertEqual((1, 0), (cnt_ba, fail_ba))
            self.assertIn("return 42", bridge.ida_export_read.__wrapped__(b_a, "main", artifact="c")["result"]["text"])

            # Case B: unresolved decompile truncation raises IDA_TRUNCATED and never writes/caches partial bundle.
            cli_b = os.path.join(tmp, "cli-trunc-fail")
            with mock.patch.object(client, "export_funcs", side_effect=ida_helper.IDAError("no batch")), \
                    mock.patch.object(client, "decompile", return_value={"data": {"code": "/* partial */"}, "truncated": True}):
                with self.assertRaises(ida_helper.IDAError) as exc_b:
                    ida_helper.export_database(client, output=cli_b, include_disasm=False)
            self.assertEqual("IDA_TRUNCATED", exc_b.exception.code)
            self.assertIsNone(ida_helper.export_state(cli_b))

            b_b = os.path.join(tmp, "b-trunc-fail")

            def _b_trunc_dec(ep, tool, args=None, **kwargs):
                if tool == "export_funcs":
                    raise bridge._IdaFailure("no batch", "IDA_ERROR")
                if tool == "decompile":
                    return {"data": {"code": "/* partial */"}, "truncated": True}
                return b_orig(ep, tool, args, **kwargs)

            with mock.patch.object(bridge, "_ida_call_tool", side_effect=_b_trunc_dec):
                with self.assertRaises(bridge._IdaFailure) as bexc_b:
                    bridge._ida_run_mcp_export(
                        f"http://127.0.0.1:{srv.port}/mcp",
                        {"allow_remote": False, "allow_unsafe": False},
                        b_b, state.input_path, state.md5, [], 10, False,
                    )
            self.assertEqual("IDA_TRUNCATED", bexc_b.exception.code)
            self.assertIsNone(bridge._ida_export_state(b_b))

            # Case C: unresolved disasm truncation raises IDA_TRUNCATED cleanly.
            cli_c = os.path.join(tmp, "cli-trunc-disasm")
            with mock.patch.object(client, "export_funcs", side_effect=ida_helper.IDAError("no batch")), \
                    mock.patch.object(client, "decompile", return_value={"data": {"code": "int main(void) { return 0; }"}, "truncated": False}), \
                    mock.patch.object(client, "disasm", return_value={"data": {"asm": {"lines": [{"addr": "0x1", "instruction": "nop"}]}}, "truncated": True}):
                with self.assertRaises(ida_helper.IDAError) as exc_c:
                    ida_helper.export_database(client, output=cli_c, include_disasm=True)
            self.assertEqual("IDA_TRUNCATED", exc_c.exception.code)
            self.assertIsNone(ida_helper.export_state(cli_c))

            b_c = os.path.join(tmp, "b-trunc-disasm")

            def _b_trunc_dis(ep, tool, args=None, **kwargs):
                if tool == "export_funcs":
                    raise bridge._IdaFailure("no batch", "IDA_ERROR")
                if tool == "decompile":
                    return {"data": {"code": "int main(void) { return 0; }"}, "truncated": False}
                if tool == "disasm":
                    return {"data": {"asm": {"lines": [{"addr": "0x1", "instruction": "nop"}]}}, "truncated": True}
                return b_orig(ep, tool, args, **kwargs)

            with mock.patch.object(bridge, "_ida_call_tool", side_effect=_b_trunc_dis):
                with self.assertRaises(bridge._IdaFailure) as bexc_c:
                    bridge._ida_run_mcp_export(
                        f"http://127.0.0.1:{srv.port}/mcp",
                        {"allow_remote": False, "allow_unsafe": False},
                        b_c, state.input_path, state.md5, [], 10, True,
                    )
            self.assertEqual("IDA_TRUNCATED", bexc_c.exception.code)
            self.assertIsNone(bridge._ida_export_state(b_c))

        # 2. Exact symbol matches beat earlier case-insensitive matches in filtered exports (limit=1).
        case_state = _FakeIDAState(module="case.exe", md5="88" * 16)
        case_state.functions_list = [
            {"addr": "0x1", "name": "foo", "size": "0x10"},
            {"addr": "0x2", "name": "Foo", "size": "0x10"},
        ]
        self.assertFalse(ida_sync_core.export_covers({"names": ["foo"], "addrs": ["0x1"], "filtered": True, "include_disasm": False}, ["Foo"]))
        self.assertTrue(ida_sync_core.export_covers({"names": ["foo"], "addrs": ["0x1"], "filtered": True, "include_disasm": False}, ["foo"]))
        self.assertIn("exact_targets", ida_sync_core.IDALIB_EXPORT_SCRIPT)

        with _ServerFixture(case_state) as srv_k, tempfile.TemporaryDirectory() as tmp:
            cli_exact = os.path.join(tmp, "cli-exact")
            client_k = ida_helper.Client(port=srv_k.port)
            pages = {
                0: {"data": [case_state.functions_list[0]], "next_offset": 1, "total": 2},
                1: {"data": [case_state.functions_list[1]], "next_offset": None, "total": 2},
            }

            def _case_pages(*, offset=0, count=100, filter_pattern="", fetch_full=False):
                return {"data": pages.get(offset, {"data": [], "next_offset": None, "total": 2})}

            with mock.patch.object(client_k, "functions", side_effect=_case_pages), \
                    mock.patch.object(
                        client_k, "export_funcs",
                        return_value={"data": {"functions": [{"addr": "0x2", "code": "int Foo(void) { return 2; }"}]}},
                    ):
                res_ex = ida_helper.export_database(client_k, output=cli_exact, functions=["Foo"], max_functions=1, include_disasm=False)
            self.assertEqual(1, res_ex["functions"])
            self.assertEqual(["Foo"], res_ex["names"])
            self.assertIn("return 2", ida_helper.read_export(cli_exact, "Foo", artifact="c")["text"])

            b_exact = os.path.join(tmp, "b-exact")
            b_orig = bridge._ida_call_tool

            def _case_bridge(ep, tool, args=None, **kwargs):
                if tool == "list_funcs":
                    off = (args or {}).get("queries", {}).get("offset", 0)
                    return {"data": pages.get(off, {"data": [], "next_offset": None, "total": 2})}
                if tool == "export_funcs":
                    return {"data": {"functions": [{"addr": "0x2", "code": "int Foo(void) { return 2; }"}]}}
                return b_orig(ep, tool, args, **kwargs)

            with mock.patch.object(bridge, "_ida_call_tool", side_effect=_case_bridge):
                cnt_ex, _ = bridge._ida_run_mcp_export(
                    f"http://127.0.0.1:{srv_k.port}/mcp",
                    {"allow_remote": False, "allow_unsafe": False},
                    b_exact, case_state.input_path, case_state.md5, ["Foo"], 1, False,
                )
            self.assertEqual(1, cnt_ex)
            b_ex_recs = bridge._ida_index_records(b_exact)
            self.assertEqual(["Foo"], [r["name"] for r in b_ex_recs])

        # 3. Escape Windows reserved DOS device names in export filename stems.
        self.assertEqual("fn_NUL", ida_sync_core.safe_function_slug("NUL"))
        self.assertEqual("fn_aux", ida_sync_core.safe_function_slug("aux"))
        self.assertEqual("fn_COM1", ida_sync_core.safe_function_slug("COM1"))
        self.assertEqual("fn_LPT9.extra", ida_sync_core.safe_function_slug("LPT9.extra"))
        self.assertIn("reserved_stems", ida_sync_core.IDALIB_EXPORT_SCRIPT)

        win_state = _FakeIDAState(module="win_dev.exe", md5="99" * 16)
        win_state.functions_list = [
            {"addr": "0x1", "name": "NUL", "size": "0x10"},
            {"addr": "0x2", "name": "AUX", "size": "0x10"},
            {"addr": "0x3", "name": "COM1", "size": "0x10"},
            {"addr": "0x4", "name": "LPT1", "size": "0x10"},
            {"addr": "0x5", "name": "fn_NUL", "size": "0x10"},
        ]
        with _ServerFixture(win_state) as srv_w, tempfile.TemporaryDirectory() as tmp:
            cli_w = os.path.join(tmp, "cli-win")
            client_w = ida_helper.Client(port=srv_w.port)
            res_w = ida_helper.export_database(client_w, output=cli_w, include_disasm=True)
            self.assertEqual(5, res_w["functions"])
            w_recs = ida_helper.index_records(cli_w)
            self.assertEqual(["NUL", "AUX", "COM1", "LPT1", "fn_NUL"], [r["name"] for r in w_recs])
            self.assertEqual(5, len({r["file_c"] for r in w_recs}))
            self.assertEqual(5, len({r["file_asm"] for r in w_recs}))
            for rec in w_recs:
                self.assertNotIn(rec["slug"].split(".", 1)[0].lower(), ida_sync_core.WINDOWS_RESERVED_STEMS)
                self.assertTrue((Path(cli_w) / rec["file_c"]).is_file())
                self.assertTrue((Path(cli_w) / rec["file_asm"]).is_file())
            self.assertIn("return 0", ida_helper.read_export(cli_w, "NUL", artifact="c")["text"])

            b_w = os.path.join(tmp, "b-win")
            b_cnt_w, _ = bridge._ida_run_mcp_export(
                f"http://127.0.0.1:{srv_w.port}/mcp",
                {"allow_remote": False, "allow_unsafe": False},
                b_w, win_state.input_path, win_state.md5, [], 10, True,
            )
            self.assertEqual(5, b_cnt_w)
            b_w_recs = bridge._ida_index_records(b_w)
            self.assertEqual(5, len({r["file_c"] for r in b_w_recs}))
            for rec in b_w_recs:
                self.assertNotIn(rec["slug"].split(".", 1)[0].lower(), ida_sync_core.WINDOWS_RESERVED_STEMS)
                self.assertTrue((Path(b_w) / rec["file_c"]).is_file())
                self.assertTrue((Path(b_w) / rec["file_asm"]).is_file())
            self.assertIn("return 0", bridge.ida_export_read.__wrapped__(b_w, "COM1", artifact="c")["result"]["text"])

    def test_round7_truncated_prototypes_full_pagination_and_symbol_before_hex(self):
        # 1. Truncated prototype preview is rejected rather than emitting set_type writes with overwrite_named=False.
        state = _FakeIDAState(module="proto_trunc.exe", md5="aa" * 16)

        class _SigGhidraClient:
            def get(self, endpoint, params=None):
                if endpoint in ("program", "/program"):
                    return {"success": True, "result": {
                        "name": "proto_trunc.exe", "executablePath": state.input_path,
                        "executableMD5": state.md5, "imageBase": "0x10000000",
                    }}
                if endpoint == "functions":
                    return {"success": True, "result": [
                        {"address": "0x10001000", "name": "fn_a", "signature": "int fn_a(int x)"},
                        {"address": "0x10001100", "name": "fn_b", "signature": "void fn_b(void)"},
                    ]}
                return {"success": True, "result": {}}

            def patch(self, endpoint, data):
                return {"success": True}

        with _ServerFixture(state) as srv:
            g_client = _SigGhidraClient()
            i_client = ida_helper.Client(port=srv.port)
            # IDA already has a prototype for fn_b on disk, omitted from truncated preview!
            with mock.patch.object(
                i_client, "export_funcs",
                return_value={
                    "data": {"functions": [{"addr": "0x140001000", "name": "sub_140001000", "prototype": "int sub_140001000(int)"}]},
                    "truncated": True,
                },
            ):
                cli_res = ida_helper.sync_annotations(
                    g_client, i_client, direction="ghidra-to-ida",
                    include_comments=False, include_signatures=True,
                    overwrite_named=False, apply=True,
                )
            self.assertEqual([], cli_res["signatures"])
            self.assertEqual(0, cli_res["results"]["applied_signatures"])
            self.assertEqual([], state.types_applied)
            unhyd_sigs = [
                c for c in cli_res["conflicts"]
                if c.get("kind") == "signature" and c.get("reason") == "destination_unhydrated"
            ]
            self.assertEqual(2, len(unhyd_sigs))

            b_orig = bridge._ida_call_tool

            def _b_trunc_proto(ep, tool, args=None, **kwargs):
                if tool == "export_funcs" and (args or {}).get("format") == "prototypes":
                    return {
                        "data": {"functions": [{"addr": "0x140001000", "name": "sub_140001000", "prototype": "int sub_140001000(int)"}]},
                        "truncated": True,
                    }
                if tool == "set_type":
                    raise AssertionError(f"unexpected set_type on truncated preview: {args}")
                return b_orig(ep, tool, args, **kwargs)

            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, params=None: g_client.get(ep, params)), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_b_trunc_proto), \
                    mock.patch.object(bridge, "_ida_read_resource", return_value={"md5": state.md5, "base": state.imagebase}):
                b_res = bridge.ida_sync.__wrapped__(
                    direction="ghidra-to-ida", include_comments=False, include_signatures=True,
                    overwrite_named=False, apply=True, ida_port=srv.port,
                )
            self.assertTrue(b_res["success"], b_res)
            self.assertEqual([], b_res["result"]["signatures"])
            self.assertEqual(0, b_res["result"]["results"]["applied_signatures"])
            self.assertEqual(
                2,
                len([c for c in b_res["result"]["conflicts"] if c.get("kind") == "signature" and c.get("reason") == "destination_unhydrated"]),
            )

        # 2. Pagination completes past 20 pages and fails explicitly on page-cap exhaustion.
        client_p = ida_helper.Client(port=13337)
        many_funcs = [{"addr": hex(0x140000000 + i * 16), "name": f"fn_{i}"} for i in range(25)]

        def _many_cli(*, offset=0, count=100, filter_pattern="", fetch_full=False):
            nxt = offset + 1 if offset + 1 < 25 else None
            return {"data": {"data": [many_funcs[offset]], "next_offset": nxt, "total": 25}}

        with mock.patch.object(client_p, "functions", side_effect=_many_cli):
            selected_cli, total_cli, comp_cli = ida_helper._collect_mcp_export_functions(client_p, [], 25)
        self.assertEqual(25, len(selected_cli))
        self.assertEqual(25, total_cli)
        self.assertTrue(comp_cli)

        with mock.patch.object(client_p, "functions", side_effect=_many_cli):
            with self.assertRaises(ida_helper.IDAError) as cap_cli:
                ida_helper._collect_mcp_export_functions(client_p, [], 25, max_pages=5)
        self.assertEqual("IDA_ERROR", cap_cli.exception.code)

        def _many_bridge(ep, tool, args=None, **kwargs):
            off = (args or {}).get("queries", {}).get("offset", 0)
            nxt = off + 1 if off + 1 < 25 else None
            return {"data": {"data": [many_funcs[off]], "next_offset": nxt, "total": 25}}

        with mock.patch.object(bridge, "_ida_call_tool", side_effect=_many_bridge):
            selected_b, total_b, comp_b = bridge._ida_collect_mcp_export_functions(
                "http://127.0.0.1:13337/mcp", {"allow_remote": False, "allow_unsafe": False}, [], 25,
            )
        self.assertEqual(25, len(selected_b))
        self.assertEqual(25, total_b)
        self.assertTrue(comp_b)

        with mock.patch.object(bridge, "_ida_call_tool", side_effect=_many_bridge):
            with self.assertRaises(bridge._IdaFailure) as cap_b:
                bridge._ida_collect_mcp_export_functions(
                    "http://127.0.0.1:13337/mcp", {"allow_remote": False, "allow_unsafe": False}, [], 25, max_pages=5,
                )
        self.assertEqual("IDA_ERROR", cap_b.exception.code)

        # 3. Bare hex targets try exact symbol lookup before falling back to hex address coercion.
        with _ServerFixture(state) as srv:
            client_t = ida_helper.Client(port=srv.port)
            sym_map = {"a1": "0x140002200", "f1": "0x140003300"}
            orig_call = client_t.call_tool

            def _cli_lookup(tool, arguments=None, **kwargs):
                if tool == "lookup_funcs":
                    q = (arguments or {}).get("queries")
                    if q in sym_map:
                        return {"data": {"result": [{"query": q, "fn": {"addr": sym_map[q], "name": q}, "error": None}]}}
                    return {"data": {"result": [{"query": q, "fn": None, "error": "Not found"}]}}
                return orig_call(tool, arguments, **kwargs)

            with mock.patch.object(client_t, "call_tool", side_effect=_cli_lookup):
                self.assertEqual("0x140002200", client_t._resolve_target_address("a1"))
                self.assertEqual("0x140003300", client_t._resolve_target_address("f1"))
                self.assertEqual("0x140009999", client_t._resolve_target_address("140009999"))
                self.assertEqual("0x140001000", client_t._resolve_target_address("0x140001000"))
                with self.assertRaises(ida_helper.IDAError) as not_found_cli:
                    client_t._resolve_target_address("cafe")
                self.assertEqual("IDA_NOT_FOUND", not_found_cli.exception.code)

            b_orig_call = bridge._ida_call_tool

            def _b_lookup(ep, tool, args=None, **kwargs):
                if tool == "lookup_funcs":
                    q = (args or {}).get("queries")
                    if q in sym_map:
                        return {"data": {"result": [{"query": q, "fn": {"addr": sym_map[q], "name": q}, "error": None}]}}
                    return {"data": {"result": [{"query": q, "fn": None, "error": "Not found"}]}}
                return b_orig_call(ep, tool, args, **kwargs)

            ep = f"http://127.0.0.1:{srv.port}/mcp"
            settings_t = {"allow_remote": False, "allow_unsafe": False}
            with mock.patch.object(bridge, "_ida_call_tool", side_effect=_b_lookup):
                self.assertEqual("0x140002200", bridge._ida_resolve_target(ep, "a1", settings_t))
                self.assertEqual("0x140003300", bridge._ida_resolve_target(ep, "f1", settings_t))
                self.assertEqual("0x140009999", bridge._ida_resolve_target(ep, "140009999", settings_t))
                self.assertEqual("0x140001000", bridge._ida_resolve_target(ep, "0x140001000", settings_t))
                with self.assertRaises(bridge._IdaFailure) as not_found_b:
                    bridge._ida_resolve_target(ep, "cafe", settings_t)
                self.assertEqual("IDA_NOT_FOUND", not_found_b.exception.code)

    def test_round8_idalib_worker_claim_protection_overflow_metadata_and_sync_text(self):
        import subprocess as real_subprocess

        # 1. Dead owner PID cannot allow reclaim while live idalib worker_pid is still running.
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp, "idalib-claim")
            dest.mkdir(parents=True, exist_ok=True)
            marker = dest / ".streaming"
            child = real_subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                marker.write_text(
                    json.dumps({"pid": 999995, "worker_pid": child.pid, "token": "worker-tok", "started_at": 1.0}),
                    encoding="utf-8",
                )
                with mock.patch.object(ida_helper, "_pid_alive", side_effect=lambda p: int(p) != 999995), \
                        mock.patch.object(bridge, "_ida_pid_alive", side_effect=lambda p: int(p) != 999995):
                    with self.assertRaises(ida_helper.IDAError) as cli_busy:
                        ida_helper._claim_export_marker(dest)
                    self.assertEqual("IDA_BUSY", cli_busy.exception.code)
                    self.assertTrue(marker.is_file())

                    with self.assertRaises(bridge._IdaFailure) as b_busy:
                        bridge._ida_claim_export_marker(str(dest), "new-job")
                    self.assertEqual("IDA_BUSY", b_busy.exception.code)
                    self.assertTrue(marker.is_file())
            finally:
                child.kill()
                child.wait(timeout=5)

            # Once both owner and worker have exited, takeover succeeds cleanly.
            with mock.patch.object(ida_helper, "_pid_alive", return_value=False):
                m_cli, t_cli = ida_helper._claim_export_marker(dest)
                self.assertNotEqual("worker-tok", t_cli)
                ida_helper._release_export_marker(m_cli, t_cli)

            marker.write_text(
                json.dumps({"pid": 999995, "worker_pid": 999994, "token": "worker-tok-2", "started_at": 1.0}),
                encoding="utf-8",
            )
            with mock.patch.object(bridge, "_ida_pid_alive", return_value=False):
                m_b, t_b = bridge._ida_claim_export_marker(str(dest), "takeover")
                self.assertNotEqual("worker-tok-2", t_b)
                bridge._ida_release_export_marker(m_b, t_b)

            # Live idalib subprocess helpers record worker_pid and pass claim_token to script.
            fake_bin = Path(tmp, "sample.exe")
            fake_bin.write_bytes(b"MZ")
            seen_marker_snapshots = []

            def _cli_worker_cb(cmd, kwargs):
                seen_marker_snapshots.append(("cli", list(cmd), json.loads((Path(tmp, "cli-run") / ".streaming").read_text(encoding="utf-8"))))
                Path(cmd[4], "fn.c").write_text("void fn(void) {}\n", encoding="utf-8")
                Path(cmd[4], "index.jsonl").write_text(json.dumps({"addr": "0x1", "name": "fn", "file_c": "fn.c", "file_asm": None}) + "\n", encoding="utf-8")

            with mock.patch("subprocess.Popen", _make_fake_popen(pid=777111, callback=_cli_worker_cb)):
                ida_helper.export_database(backend="idalib", idb_path=str(fake_bin), output=os.path.join(tmp, "cli-run"))
            self.assertEqual(777111, seen_marker_snapshots[0][2]["worker_pid"])
            self.assertEqual(seen_marker_snapshots[0][2]["token"], seen_marker_snapshots[0][1][8])

            def _b_worker_cb(cmd, kwargs):
                seen_marker_snapshots.append(("bridge", list(cmd), json.loads((Path(tmp, "b-run") / ".streaming").read_text(encoding="utf-8"))))
                Path(cmd[4], "fn.c").write_text("void fn(void) {}\n", encoding="utf-8")
                Path(cmd[4], "index.jsonl").write_text(json.dumps({"addr": "0x1", "name": "fn", "file_c": "fn.c", "file_asm": None}) + "\n", encoding="utf-8")

            with mock.patch.object(bridge.subprocess, "Popen", _make_fake_popen(pid=888222, callback=_b_worker_cb)):
                bridge._ida_run_idalib_export(str(fake_bin), os.path.join(tmp, "b-run"), [], 10, False)
            self.assertEqual(888222, seen_marker_snapshots[1][2]["worker_pid"])
            self.assertEqual(seen_marker_snapshots[1][2]["token"], seen_marker_snapshots[1][1][8])
            self.assertIn("CLAIM_LOST", ida_sync_core.IDALIB_EXPORT_SCRIPT)

        # 2. Overflow metadata (`truncated` + `download_url`) is preserved across all bridge read tools.
        state = _FakeIDAState()
        with _ServerFixture(state) as srv:
            seen_fetch_full = []

            def _trunc_tool(ep, tool, args=None, fetch_full=False, **kwargs):
                seen_fetch_full.append((tool, fetch_full))
                if tool == "server_health":
                    return {"data": {"status": "ok"}, "truncated": False, "download_url": None}
                if tool == "list_funcs":
                    return {"data": [{"data": [state.functions_list[0]], "next_offset": 1, "total": 2}], "truncated": True, "download_url": "/output/full-123.json"}
                if tool == "survey_binary":
                    return {"data": {"metadata": {"module": "sample.exe", "md5": state.md5}, "statistics": {"total_functions": 2}}, "truncated": True, "download_url": "/output/full-123.json"}
                if tool == "decompile":
                    return {"data": {"addr": "0x140001000", "code": "int main(void) { return 0; }"}, "truncated": True, "download_url": "/output/full-123.json"}
                if tool == "disasm":
                    return {"data": {"addr": "0x140001000", "name": "main", "lines": ["ret"]}, "truncated": True, "download_url": "/output/full-123.json"}
                if tool == "xref_query":
                    return {"data": [{"addr": "0x140001000", "xrefs": [{"addr": "0x1"}]}], "truncated": True, "download_url": "/output/full-123.json"}
                if tool == "find_regex":
                    return {"data": {"n": 1, "matches": [{"addr": "0x1", "string": "hi"}]}, "truncated": True, "download_url": "/output/full-123.json"}
                return {"data": {}, "truncated": False, "download_url": None}

            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_trunc_tool):
                r_fns = bridge.ida_functions.__wrapped__(ida_port=srv.port)
                r_srv = bridge.ida_survey.__wrapped__(ida_port=srv.port)
                r_dec = bridge.ida_decompile.__wrapped__("0x140001000", ida_port=srv.port)
                r_dis = bridge.ida_disasm.__wrapped__("0x140001000", ida_port=srv.port)
                r_xrf = bridge.ida_xrefs.__wrapped__("0x140001000", ida_port=srv.port)
                r_str = bridge.ida_strings.__wrapped__(ida_port=srv.port)
                bridge.ida_functions.__wrapped__(fetch_full=True, ida_port=srv.port)
                bridge.ida_xrefs.__wrapped__("0x140001000", fetch_full=True, ida_port=srv.port)

            for r in (r_fns, r_srv, r_dec, r_dis, r_xrf, r_str):
                self.assertTrue(r["success"], r)
                self.assertTrue(r["result"]["truncated"], r)
                self.assertEqual("/output/full-123.json", r["result"]["download_url"], r)
            self.assertIn("/output/full-123.json", bridge.format_ida_result(r_srv))
            self.assertIn("(truncated)", bridge.format_ida_result(r_dis))
            self.assertIn("/output/full-123.json", bridge.format_ida_result(r_dec))
            self.assertIn(("list_funcs", True), seen_fetch_full)
            self.assertIn(("xref_query", True), seen_fetch_full)

        # 3. format_ida_result displays actual applied/failed mutation counts and per-item errors.
        sync_failed_text = bridge.format_ida_result({
            "success": True,
            "result": {
                "direction": "ghidra-to-ida",
                "applied": True,
                "matched_functions": 2,
                "renames": [{"rva": "0x1000", "target_addr": "0x140001000", "old_name": "sub_1", "new_name": "dup_name"}],
                "comments": [],
                "signatures": [],
                "conflicts": [],
                "summary": {"matched_functions": 2, "renames": 2, "comments": 0, "signatures": 0, "conflicts": 0},
                "results": {
                    "renames": [{"addr": "0x140001000", "ok": False, "error": "name exists"}],
                    "comments": [],
                    "signatures": [],
                    "applied_renames": 0,
                    "applied_comments": 0,
                    "applied_signatures": 0,
                    "failed": 2,
                },
            },
        })
        self.assertIn("applied with failures", sync_failed_text)
        self.assertIn("0 rename(s)", sync_failed_text)
        self.assertIn("2 failed", sync_failed_text)
        self.assertIn("name exists", sync_failed_text)

    def test_round9_sync_mutation_overflow_listing_overflow_full_pages_and_error_only_failures(self):
        from ghydra.formatters.table_formatter import TableFormatter

        # 1. tally_ida_mutations reconciles truncated previews against summary & expected counts.
        r_out, r_ok, r_fail = ida_sync_core.tally_ida_mutations(
            "rename",
            {"func": [{"addr": "0x140001000", "ok": True}], "summary": {"ok": 1, "failed": 1}},
            2,
            truncated=True,
        )
        self.assertEqual((1, 1), (r_ok, r_fail))
        self.assertEqual(2, len(r_out))
        self.assertIn("truncated", r_out[-1]["error"].lower())

        r_empty_out, r_empty_ok, r_empty_fail = ida_sync_core.tally_ida_mutations(
            "rename", {}, 3, truncated=True
        )
        self.assertEqual((0, 3), (r_empty_ok, r_empty_fail))
        self.assertEqual(1, len(r_empty_out))
        self.assertIs(r_empty_out[0]["ok"], False)

        c_out, c_ok, c_fail = ida_sync_core.tally_ida_mutations(
            "comment", [{"addr": "0x140001000", "ok": True}], 3, truncated=True
        )
        self.assertEqual((1, 2), (c_ok, c_fail))
        self.assertTrue(any(item.get("ok") is False for item in c_out))

        s_out, s_ok, s_fail = ida_sync_core.tally_ida_mutations(
            "signature", None, 2, truncated=True
        )
        self.assertEqual((0, 2), (s_ok, s_fail))
        self.assertTrue(any(item.get("ok") is False for item in s_out))

        # 2. Both CLI sync_annotations and bridge.ida_sync request fetch_full=True on mutation RPCs
        #    and treat truncated sync responses conservatively.
        state = _FakeIDAState()

        class _SyncGhidra:
            def get(self, endpoint, params=None):
                if endpoint in ("program", "/program"):
                    return {"success": True, "result": {
                        "name": "sample.exe", "executablePath": state.input_path,
                        "executableMD5": state.md5, "imageBase": "10000000",
                    }}
                if endpoint == "functions":
                    return {"success": True, "result": [
                        {"address": "10001000", "name": "renamed_ok", "comment": "c1", "signature": "void renamed_ok(void)"},
                        {"address": "10001100", "name": "dup_collision", "comment": "", "signature": ""},
                    ]}
                return {"success": True, "result": {}}

        seen_cli_fetch = []
        seen_bridge_fetch = []

        def _fake_rpc_reply(tool_name, args, fetch_full, record):
            record.append((tool_name, bool(fetch_full), args))
            if tool_name == "server_health":
                return {"data": {"status": "ok", "input_path": state.input_path, "imagebase": state.imagebase}}
            if tool_name == "list_funcs":
                return {"data": [{"data": [
                    {"addr": "0x140001000", "name": "sub_140001000"},
                    {"addr": "0x140001100", "name": "sub_140001100"},
                ], "next_offset": None, "total": 2}]}
            if tool_name == "disasm":
                return {"data": {"asm": {"lines": [{"addr": (args or {}).get("addr", ""), "instruction": "nop"}]}}}
            if tool_name == "export_funcs":
                return {"data": {"format": "prototypes", "functions": [
                    {"addr": "0x140001000", "name": "sub_140001000", "prototype": ""},
                    {"addr": "0x140001100", "name": "sub_140001100", "prototype": ""},
                ]}}
            if tool_name == "rename":
                return {
                    "data": {"func": [{"addr": "0x140001000", "ok": True}], "summary": {"ok": 1, "failed": 1}},
                    "truncated": True,
                    "download_url": "/output/rename-trunc.json",
                }
            if tool_name == "set_comments":
                return {"data": [{"addr": "0x140001000", "ok": True}], "truncated": False}
            if tool_name == "set_type":
                return {"data": [{"addr": "0x140001000", "ok": True}], "truncated": False}
            return {"data": {}}

        with _ServerFixture(state) as srv:
            i_client = ida_helper.Client(port=srv.port)
            with mock.patch.object(
                i_client,
                "call_tool",
                side_effect=lambda name, arguments=None, *, fetch_full=False, **kw: _fake_rpc_reply(
                    name, arguments, fetch_full, seen_cli_fetch
                ),
            ):
                cli_res = ida_helper.sync_annotations(
                    _SyncGhidra(), i_client,
                    direction="ghidra-to-ida",
                    include_comments=True,
                    include_signatures=True,
                    apply=True,
                )
            for mut_tool in ("rename", "set_comments", "set_type"):
                self.assertIn(mut_tool, [t for t, ff, _ in seen_cli_fetch if ff])
            self.assertEqual(1, cli_res["results"]["applied_renames"])
            self.assertEqual(1, cli_res["results"]["failed"])
            self.assertTrue(cli_res["results"].get("truncated"))

            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, params=None: _SyncGhidra().get(ep, params)), \
                    mock.patch.object(
                        bridge,
                        "_ida_call_tool",
                        side_effect=lambda ep, name, args=None, fetch_full=False, **kw: _fake_rpc_reply(
                            name, args, fetch_full, seen_bridge_fetch
                        ),
                    ):
                b_res = bridge.ida_sync.__wrapped__(
                    direction="ghidra-to-ida",
                    include_comments=True,
                    include_signatures=True,
                    apply=True,
                    ida_port=srv.port,
                )
            for mut_tool in ("rename", "set_comments", "set_type"):
                self.assertIn(mut_tool, [t for t, ff, _ in seen_bridge_fetch if ff])
            self.assertEqual(1, b_res["result"]["results"]["applied_renames"])
            self.assertEqual(1, b_res["result"]["results"]["failed"])
            self.assertTrue(b_res["result"]["results"].get("truncated"))

        # 3. Text output via _render_tool_output renders truncation metadata on populated and empty
        #    ida_functions, ida_xrefs, and ida_strings responses.
        populated_cases = [
            ("ida_functions", {"success": True, "result": {
                "data": [{"addr": "0x1", "name": "f0", "size": "0x10"}],
                "next_offset": 1,
                "truncated": True,
                "download_url": "/output/full-fns.json",
            }}, "/output/full-fns.json"),
            ("ida_xrefs", {"success": True, "result": {
                "target": "0x140001000",
                "xrefs": [{"direction": "to", "type": "code", "addr": "0x2"}],
                "truncated": True,
                "download_url": "/output/full-xrefs.json",
            }}, "/output/full-xrefs.json"),
            ("ida_strings", {"success": True, "result": {
                "n": 1,
                "matches": [{"addr": "0x3", "string": "hello"}],
                "truncated": True,
                "download_url": "/output/full-strs.json",
            }}, "/output/full-strs.json"),
        ]
        empty_cases = [
            ("ida_functions", {"success": True, "result": {
                "data": [], "truncated": True, "download_url": "/output/empty-fns.json",
            }}, "No IDA functions matched.", "/output/empty-fns.json"),
            ("ida_xrefs", {"success": True, "result": {
                "target": "0x140001000", "xrefs": [], "truncated": True, "download_url": "/output/empty-xrefs.json",
            }}, "No IDA cross-references for 0x140001000.", "/output/empty-xrefs.json"),
            ("ida_strings", {"success": True, "result": {
                "n": 0, "matches": [], "truncated": True, "download_url": "/output/empty-strs.json",
            }}, "No matching IDA strings.", "/output/empty-strs.json"),
        ]
        for tool_name, env, dl_url in populated_cases:
            rendered = bridge._render_tool_output(env, tool_name, {})
            self.assertIn("truncated", rendered)
            self.assertIn(dl_url, rendered)
            self.assertIn("fetch_full=True", rendered)
        for tool_name, env, prefix, dl_url in empty_cases:
            rendered = bridge._render_tool_output(env, tool_name, {})
            self.assertIn(prefix, rendered)
            self.assertIn(dl_url, rendered)
            self.assertIn("fetch_full=True", rendered)

        # 4. Full requested pages render past row 100 across functions (200), strings (150), and xrefs (150).
        fn_page = [{"addr": f"0x{0x1000 + i:x}", "name": f"fn_{i}", "size": "0x10"} for i in range(200)]
        fn_text = bridge.format_ida_result({"success": True, "result": {"data": fn_page, "next_offset": 200}})
        self.assertIn("fn_0", fn_text)
        self.assertIn("fn_199", fn_text)
        self.assertIn("Next offset: 200", fn_text)

        str_page = [{"addr": f"0x{0x2000 + i:x}", "string": f"str_{i}"} for i in range(150)]
        str_text = bridge.format_ida_result({"success": True, "result": {"matches": str_page}})
        self.assertIn("str_0", str_text)
        self.assertIn("str_149", str_text)

        xr_page = [{"direction": "to", "type": "code", "addr": f"0x{0x3000 + i:x}"} for i in range(150)]
        xr_text = bridge.format_ida_result({"success": True, "result": {"target": "0x140001000", "xrefs": xr_page}})
        self.assertIn("0x3000", xr_text)
        self.assertIn("0x3095", xr_text)

        # 5. Error-only failure entries (no `ok` key) render in both bridge and CLI table formatters.
        err_only_payload = {
            "direction": "ghidra-to-ida",
            "applied": True,
            "matched_functions": 2,
            "renames": [],
            "comments": [],
            "signatures": [],
            "conflicts": [],
            "summary": {"matched_functions": 2, "renames": 1, "comments": 0, "signatures": 1, "conflicts": 0},
            "results": {
                "renames": [{"addr": "0x140001000", "error": "name exists"}],
                "comments": [],
                "signatures": [{"addr": "0x140001100", "error": "bad sig"}],
                "applied_renames": 0,
                "applied_comments": 0,
                "applied_signatures": 0,
                "failed": 2,
            },
        }
        bridge_err_text = bridge.format_ida_result({"success": True, "result": err_only_payload})
        self.assertIn("failed rename 0x140001000: name exists", bridge_err_text)
        self.assertIn("failed signature 0x140001100: bad sig", bridge_err_text)

        cli_err_text = TableFormatter(use_colors=False).format_ida({"kind": "sync", "data": err_only_payload})
        self.assertIn("0x140001000: name exists", cli_err_text)
        self.assertIn("0x140001100: bad sig", cli_err_text)

    def test_round10_explicit_port_precedence_and_cli_read_overflow_metadata(self):
        # 1. Explicit port/host override inherited ida.url / GHYDRA_IDA_URL in both CLI & bridge.
        state_a = _FakeIDAState(module="idb_a.exe", md5="aa" * 16)
        state_b = _FakeIDAState(module="idb_b.exe", md5="bb" * 16)
        runner = CliRunner()
        with _ServerFixture(state_a) as srv_a, _ServerFixture(state_b) as srv_b:
            url_a = f"http://127.0.0.1:{srv_a.port}/mcp"
            url_b = f"http://127.0.0.1:{srv_b.port}/mcp"
            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1", "GHYDRA_IDA_URL": url_a}, clear=False):
                # Explicit port beats inherited env URL.
                c_port, _ = ida_helper.resolve_client(port=srv_b.port)
                self.assertEqual(url_b, c_port.endpoint)

                # Explicit url still beats explicit port.
                c_url, _ = ida_helper.resolve_client(port=srv_b.port, url=url_a)
                self.assertEqual(url_a, c_url.endpoint)

                # Explicit host alone does not fall back to inherited URL on another host.
                c_host, _ = ida_helper.resolve_client(host="127.0.0.1")
                self.assertEqual("http://127.0.0.1:13337/mcp", c_host.endpoint)

                # Section config url is also overridden by explicit port, and config port beats env URL.
                c_cfg_url, _ = ida_helper.resolve_client(section={"enabled": True, "url": url_a}, port=srv_b.port)
                self.assertEqual(url_b, c_cfg_url.endpoint)
                c_cfg_port, _ = ida_helper.resolve_client(section={"enabled": True, "port": srv_b.port})
                self.assertEqual(url_b, c_cfg_port.endpoint)

                # Bridge endpoint selection follows the exact same precedence.
                with mock.patch.object(bridge, "KUNA_CONFIG_FILE", os.path.join(os.path.dirname(ida_helper.__file__), "__nonexistent_cfg__.json")):
                    ep_port, _ = bridge._ida_select_endpoint(ida_port=srv_b.port)
                    self.assertEqual(url_b, ep_port)
                    ep_url, _ = bridge._ida_select_endpoint(ida_port=srv_b.port, ida_url=url_a)
                    self.assertEqual(url_a, ep_url)

                # End-to-end CLI invocation with GHYDRA_IDA_URL pointing at srv_a hits srv_b when --ida-port is passed.
                r_call = runner.invoke(
                    cli,
                    ["--json", "ida", "call", "lookup_funcs", "--json-args", '{"queries":"main"}', "--ida-port", str(srv_b.port)],
                    env={"GHYDRA_IDA": "1", "GHYDRA_IDA_URL": url_a},
                )
                self.assertEqual(0, r_call.exit_code, r_call.output)
                self.assertEqual(0, len(state_a.calls), state_a.calls)
                self.assertEqual(["lookup_funcs"], [c["tool"] for c in state_b.calls])

        # 2. All CLI read commands preserve `truncated` + `download_url` in JSON & table modes,
        #    and `xrefs` / `strings` forward `--full`.
        seen_client_calls = []

        class _OverflowClient:
            def survey(self, *, detail_level="standard", fetch_full=False):
                seen_client_calls.append(("survey", fetch_full))
                return {
                    "data": {"metadata": {"module": "sample.exe", "md5": "11" * 16}, "statistics": {"total_functions": 1}},
                    "truncated": True,
                    "download_url": "/output/cli-r10.json",
                }

            def functions(self, *, offset=0, count=100, filter_pattern="", fetch_full=False, populated=True):
                seen_client_calls.append(("functions", fetch_full))
                data = (
                    {"data": [{"addr": "0x1", "name": "f0", "size": "0x10"}], "next_offset": 1, "total": 2}
                    if populated
                    else {"data": [], "next_offset": None, "total": 0}
                )
                return {"data": data, "truncated": True, "download_url": "/output/cli-r10.json"}

            def decompile(self, target, *, include_addresses=True, max_lines=500, offset=0, fetch_full=False):
                seen_client_calls.append(("decompile", fetch_full))
                return {
                    "data": {"addr": "0x1", "code": "int f0(void) { return 0; }", "lines": 1},
                    "truncated": True,
                    "download_url": "/output/cli-r10.json",
                }

            def disasm(self, target, *, max_instructions=200, offset=0, fetch_full=False):
                seen_client_calls.append(("disasm", fetch_full))
                return {
                    "data": {"addr": "0x1", "name": "f0", "asm": {"lines": [{"addr": "0x1", "instruction": "ret"}]}},
                    "truncated": True,
                    "download_url": "/output/cli-r10.json",
                }

            def xrefs(self, target, *, direction="both", xref_type="any", limit=100, offset=0, fetch_full=False, populated=True):
                seen_client_calls.append(("xrefs", fetch_full))
                data = (
                    {"target": target, "xrefs": [{"direction": "to", "type": "code", "addr": "0x2"}]}
                    if populated
                    else {"target": target, "xrefs": []}
                )
                return {"data": data, "truncated": True, "download_url": "/output/cli-r10.json"}

            def strings(self, *, pattern=".*", limit=100, offset=0, fetch_full=False, populated=True):
                seen_client_calls.append(("strings", fetch_full))
                data = (
                    {"matches": [{"addr": "0x3", "string": "hello"}]}
                    if populated
                    else {"matches": []}
                )
                return {"data": data, "truncated": True, "download_url": "/output/cli-r10.json"}

        fake_client = _OverflowClient()
        with mock.patch.dict(os.environ, {}, clear=False), \
                mock.patch("ghydra.cli.ida._client", return_value=(fake_client, {})):
            os.environ.pop("GHYDRA_JSON", None)
            for cmd in (
                ["ida", "survey"],
                ["ida", "functions"],
                ["ida", "decompile", "0x1"],
                ["ida", "disasm", "0x1"],
                ["ida", "xrefs", "0x1"],
                ["ida", "strings"],
            ):
                os.environ.pop("GHYDRA_JSON", None)
                r_tbl = runner.invoke(cli, cmd)
                self.assertEqual(0, r_tbl.exit_code, f"{cmd} table: {r_tbl.output}")
                self.assertIn("truncated", r_tbl.output.lower(), f"{cmd}: {r_tbl.output}")
                self.assertIn("/output/cli-r10.json", r_tbl.output, f"{cmd}: {r_tbl.output}")
                self.assertIn("--full", r_tbl.output, f"{cmd}: {r_tbl.output}")

                r_json = runner.invoke(cli, ["--json"] + cmd)
                self.assertEqual(0, r_json.exit_code, f"{cmd} --json: {r_json.output}")
                parsed = json.loads(r_json.output)
                self.assertIs(parsed["data"]["truncated"], True, f"{cmd}: {parsed}")
                self.assertEqual("/output/cli-r10.json", parsed["data"]["download_url"], f"{cmd}: {parsed}")

            # Verify empty listing previews still emit overflow banners in table mode.
            orig_funcs = fake_client.functions
            orig_xrefs = fake_client.xrefs
            orig_strings = fake_client.strings
            fake_client.functions = lambda **kw: orig_funcs(populated=False, **kw)
            fake_client.xrefs = lambda t, **kw: orig_xrefs(t, populated=False, **kw)
            fake_client.strings = lambda **kw: orig_strings(populated=False, **kw)
            os.environ.pop("GHYDRA_JSON", None)
            for cmd in (["ida", "functions"], ["ida", "xrefs", "0x1"], ["ida", "strings"]):
                r_empty = runner.invoke(cli, cmd)
                self.assertEqual(0, r_empty.exit_code, f"empty {cmd}: {r_empty.output}")
                self.assertIn("/output/cli-r10.json", r_empty.output, f"empty {cmd}: {r_empty.output}")
                self.assertIn("--full", r_empty.output, f"empty {cmd}: {r_empty.output}")

            # Verify `--full` forwards `fetch_full=True` on `xrefs` and `strings`.
            r_xf = runner.invoke(cli, ["ida", "xrefs", "0x1", "--full"])
            self.assertEqual(0, r_xf.exit_code, r_xf.output)
            r_st = runner.invoke(cli, ["ida", "strings", "--full"])
            self.assertEqual(0, r_st.exit_code, r_st.output)
            self.assertIn(("xrefs", True), seen_client_calls)
            self.assertIn(("strings", True), seen_client_calls)

    def test_round11_disasm_coverage_on_failure_and_export_job_id_text(self):
        import time

        # 1. Both CLI and bridge exporters must NOT record include_disasm=True when fallback
        #    disassembly fails (e.g. IDA_BUSY), and must retry cleanly once IDA recovers.
        state = _FakeIDAState()
        state.functions_list = [{"addr": "0x140001000", "name": "main", "size": "0x10"}]
        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            cli_dir = os.path.join(tmp, "cli-busy-disasm")
            client = ida_helper.Client(port=srv.port)
            disasm_should_fail = [True]

            def _c_only_export_funcs(addrs, fmt="json", *, fetch_full=True):
                return {"data": {"functions": [{"addr": "0x140001000", "code": "int main(void) { return 0; }"}]}}

            def _flaky_cli_disasm(addr, *, max_instructions=200, offset=0, fetch_full=False):
                if disasm_should_fail[0]:
                    raise ida_helper.IDAError("busy", code="IDA_BUSY")
                return {"data": {"addr": addr, "asm": {"lines": [{"addr": "140001000", "instruction": "ret"}]}}}

            with mock.patch.object(client, "export_funcs", side_effect=_c_only_export_funcs), \
                    mock.patch.object(client, "disasm", side_effect=_flaky_cli_disasm):
                exp1 = ida_helper.export_database(client, output=cli_dir, include_disasm=True)
                self.assertFalse(exp1["reused"])
                self.assertEqual(1, exp1["failed"])
                self.assertFalse(exp1["include_disasm"])
                meta1 = json.loads(Path(cli_dir, ".ghydra.json").read_text(encoding="utf-8"))
                self.assertIs(meta1["include_disasm"], False)

                disasm_should_fail[0] = False
                exp2 = ida_helper.export_database(client, output=cli_dir, include_disasm=True)
                self.assertFalse(exp2["reused"])
                self.assertEqual(0, exp2["failed"])
                self.assertTrue(exp2["include_disasm"])
                self.assertIn("ret", ida_helper.read_export(cli_dir, "main", artifact="asm")["text"])

                exp3 = ida_helper.export_database(client, output=cli_dir, include_disasm=True)
                self.assertTrue(exp3["reused"])

            # Bridge path (`ida_export_start`) obeys the same fail-closed coverage rule AND
            # emits generated `job_id` + poll hint in default text output.
            orig_call = bridge._ida_call_tool
            bridge_disasm_fail = [True]

            def _flaky_bridge_tool(endpoint, tool_name, args=None, **kwargs):
                if tool_name == "export_funcs":
                    return {"data": {"functions": [{"addr": "0x140001000", "code": "int main(void) { return 0; }"}]}}
                if tool_name == "disasm":
                    if bridge_disasm_fail[0]:
                        raise bridge._IdaFailure("busy", "IDA_BUSY")
                    return {"data": {"addr": "0x140001000", "asm": {"lines": [{"addr": "140001000", "instruction": "nop"}]}}}
                return orig_call(endpoint, tool_name, args, **kwargs)

            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": os.path.join(tmp, "bstate"), "GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_flaky_bridge_tool):
                b1 = bridge.ida_export_start.__wrapped__(include_disasm=True, ida_port=srv.port)
                self.assertTrue(b1["success"], b1)
                gen_id = b1["result"]["id"]
                rendered_running = bridge._render_tool_output(b1, "ida_export_start", {})
                self.assertIn(f"Job ID: {gen_id}", rendered_running)
                self.assertIn(f'ida_export_status(job_id="{gen_id}")', rendered_running)

                deadline = time.time() + 5.0
                st1 = b1
                while st1["result"]["status"] == "running" and time.time() < deadline:
                    time.sleep(0.05)
                    st1 = bridge.ida_export_status.__wrapped__(job_id=gen_id)
                self.assertEqual("done", st1["result"]["status"])
                self.assertEqual(1, st1["result"]["failed"])
                b_dir = st1["result"]["dir"]
                self.assertIs(json.loads(Path(b_dir, ".ghydra.json").read_text(encoding="utf-8"))["include_disasm"], False)
                self.assertIs(bridge._ida_export_state(b_dir)["include_disasm"], False)

                # Recover IDA disasm and start again without force=True -> must NOT reuse broken asm bundle.
                bridge_disasm_fail[0] = False
                b2 = bridge.ida_export_start.__wrapped__(include_disasm=True, ida_port=srv.port)
                self.assertTrue(b2["success"], b2)
                self.assertFalse(b2["result"]["reused"])
                gen_id2 = b2["result"]["id"]
                deadline = time.time() + 5.0
                st2 = b2
                while st2["result"]["status"] == "running" and time.time() < deadline:
                    time.sleep(0.05)
                    st2 = bridge.ida_export_status.__wrapped__(job_id=gen_id2)
                self.assertEqual("done", st2["result"]["status"])
                self.assertEqual(0, st2["result"]["failed"])
                self.assertIs(bridge._ida_export_state(b_dir)["include_disasm"], True)

                b3 = bridge.ida_export_start.__wrapped__(include_disasm=True, ida_port=srv.port)
                self.assertTrue(b3["result"]["reused"])
                rendered_reused = bridge._render_tool_output(b3, "ida_export_start", {})
                self.assertIn(f"Job ID: {b3['result']['id']}", rendered_reused)

            # 2. Tampered/legacy meta claiming include_disasm=True when file_asm is null or missing on disk
            #    must still report include_disasm=False.
            tampered_dir = Path(tmp, "tampered-meta")
            tampered_dir.mkdir(parents=True, exist_ok=True)
            (tampered_dir / "fn.c").write_text("void fn(void) {}\n", encoding="utf-8")
            (tampered_dir / "index.jsonl").write_text(
                json.dumps({"addr": "0x1", "name": "fn", "slug": "fn", "file_c": "fn.c", "file_asm": None}) + "\n",
                encoding="utf-8",
            )
            (tampered_dir / ".ghydra.json").write_text(
                json.dumps({"binary": "x", "include_disasm": True, "complete": True}),
                encoding="utf-8",
            )
            self.assertIs(ida_helper.export_state(tampered_dir)["include_disasm"], False)
            self.assertIs(bridge._ida_export_state(str(tampered_dir))["include_disasm"], False)

    def test_round12_c_coverage_asm_truncation_read_and_proactive_hardening(self):
        import time
        from ghydra.formatters.table_formatter import TableFormatter

        state = _FakeIDAState()
        state.functions_list = [{"addr": "0x140001000", "name": "main", "size": "0x10"}]
        runner = CliRunner()

        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            # 1. C-artifact coverage: transient decompile failure with succeeding disasm must NOT be reused.
            cli_c_dir = os.path.join(tmp, "cli-c-fail")
            client = ida_helper.Client(port=srv.port)
            decomp_should_fail = [True]

            def _flaky_decompile(addr, *, include_addresses=True, max_lines=500, offset=0, fetch_full=False):
                if decomp_should_fail[0]:
                    raise ida_helper.IDAError("busy", code="IDA_BUSY")
                return {"data": {"addr": addr, "code": "int main(void) { return 42; }", "truncated": False}}

            with mock.patch.object(client, "export_funcs", side_effect=ida_helper.IDAError("busy", code="IDA_BUSY")), \
                    mock.patch.object(client, "decompile", side_effect=_flaky_decompile):
                c1 = ida_helper.export_database(client, output=cli_c_dir, include_disasm=True)
                self.assertFalse(c1["reused"])
                self.assertEqual(1, c1["failed"])
                self.assertIs(c1["c_complete"], False)
                self.assertTrue(c1["include_disasm"])
                self.assertFalse(ida_sync_core.export_covers(c1, None, max_functions=500, include_disasm=False))

                # Retry after decompile recovers must re-export rather than reuse broken C bundle.
                decomp_should_fail[0] = False
                c2 = ida_helper.export_database(client, output=cli_c_dir, include_disasm=True)
                self.assertFalse(c2["reused"])
                self.assertEqual(0, c2["failed"])
                self.assertIs(c2["c_complete"], True)
                self.assertIn("return 42", ida_helper.read_export(cli_c_dir, "main", artifact="c")["text"])

                c3 = ida_helper.export_database(client, output=cli_c_dir, include_disasm=True)
                self.assertTrue(c3["reused"])

            # Same C-artifact coverage check on bridge `ida_export_start`.
            orig_call = bridge._ida_call_tool
            bridge_decomp_fail = [True]

            def _bridge_c_tool(endpoint, tool_name, args=None, **kwargs):
                if tool_name == "export_funcs":
                    raise bridge._IdaFailure("busy", "IDA_BUSY")
                if tool_name == "decompile":
                    if bridge_decomp_fail[0]:
                        raise bridge._IdaFailure("busy", "IDA_BUSY")
                    return {"data": {"addr": "0x140001000", "code": "int main(void) { return 77; }", "truncated": False}}
                return orig_call(endpoint, tool_name, args, **kwargs)

            bstate = os.path.join(tmp, "bstate-c")
            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": bstate, "GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_bridge_c_tool):
                b1 = bridge.ida_export_start.__wrapped__(include_disasm=True, ida_port=srv.port)
                self.assertTrue(b1["success"], b1)
                deadline = time.time() + 5.0
                st1 = b1
                while st1["result"]["status"] == "running" and time.time() < deadline:
                    time.sleep(0.05)
                    st1 = bridge.ida_export_status.__wrapped__(job_id=b1["result"]["id"])
                b_dir = st1["result"]["dir"]
                self.assertEqual(1, st1["result"]["failed"])
                self.assertIs(bridge._ida_export_state(b_dir)["c_complete"], False)

                bridge_decomp_fail[0] = False
                b2 = bridge.ida_export_start.__wrapped__(include_disasm=True, ida_port=srv.port)
                self.assertFalse(b2["result"]["reused"])
                deadline = time.time() + 5.0
                st2 = b2
                while st2["result"]["status"] == "running" and time.time() < deadline:
                    time.sleep(0.05)
                    st2 = bridge.ida_export_status.__wrapped__(job_id=b2["result"]["id"])
                self.assertEqual(0, st2["result"]["failed"])
                self.assertIs(bridge._ida_export_state(b_dir)["c_complete"], True)

                b3 = bridge.ida_export_start.__wrapped__(include_disasm=True, ida_port=srv.port)
                self.assertTrue(b3["result"]["reused"])

            # Tampered/legacy meta missing file_c must yield c_complete=False.
            tampered_c = Path(tmp, "tampered-c")
            tampered_c.mkdir(parents=True, exist_ok=True)
            (tampered_c / "fn.asm").write_text("0x1: ret\n", encoding="utf-8")
            (tampered_c / "index.jsonl").write_text(
                json.dumps({"addr": "0x1", "name": "fn", "slug": "fn", "file_c": None, "file_asm": "fn.asm"}) + "\n",
                encoding="utf-8",
            )
            (tampered_c / ".ghydra.json").write_text(
                json.dumps({"binary": "x", "c_complete": True, "include_disasm": True, "complete": True}),
                encoding="utf-8",
            )
            self.assertIs(ida_helper.export_state(tampered_c)["c_complete"], False)
            self.assertIs(bridge._ida_export_state(str(tampered_c))["c_complete"], False)

            # 2. Preserve recorded `asm_truncated` / `c_truncated` when reading artifacts or MCP resources.
            trunc_dir = Path(tmp, "trunc-read")
            trunc_dir.mkdir(parents=True, exist_ok=True)
            (trunc_dir / "main.c").write_text("// page0\n", encoding="utf-8")
            (trunc_dir / "main.asm").write_text("0x140001000: ret\n", encoding="utf-8")
            (trunc_dir / "index.jsonl").write_text(
                json.dumps({
                    "addr": "0x140001000", "name": "main", "slug": "main",
                    "file_c": "main.c", "file_asm": "main.asm",
                    "c_truncated": True, "asm_truncated": True,
                }) + "\n",
                encoding="utf-8",
            )
            (trunc_dir / ".ghydra.json").write_text(
                json.dumps({"binary": "x", "complete": True, "c_complete": False, "include_disasm": False}),
                encoding="utf-8",
            )
            cli_asm_read = ida_helper.read_export(trunc_dir, "main", artifact="asm", max_bytes=40000)
            self.assertIs(cli_asm_read["truncated"], True)
            self.assertIs(cli_asm_read["asm_truncated"], True)
            cli_c_read = ida_helper.read_export(trunc_dir, "main", artifact="c", max_bytes=40000)
            self.assertIs(cli_c_read["truncated"], True)
            self.assertIs(cli_c_read["c_truncated"], True)

            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False):
                b_asm_read = bridge.ida_export_read.__wrapped__(str(trunc_dir), function="main", artifact="asm", max_bytes=40000)
                self.assertTrue(b_asm_read["success"], b_asm_read)
                self.assertIs(b_asm_read["result"]["truncated"], True)
                self.assertIs(b_asm_read["result"]["asm_truncated"], True)
                self.assertIn("[truncated]", bridge.format_ida_result(b_asm_read))

                with mock.patch.object(bridge, "_ida_export_dir_for", return_value=str(trunc_dir)):
                    res_asm_text = bridge.ida_export_asm_resource("0123456789ab", "main")
                    res_c_text = bridge.ida_export_c_resource("0123456789ab", "main")
                self.assertIn("WARNING: disassembly truncated", res_asm_text)
                self.assertIn("WARNING: decompilation truncated", res_c_text)

            # 3. Proactive: multi-page decompile fallback pagination in CLI & bridge exporters.
            dec_pages = {
                0: {"addr": "0x140001000", "code": "int main(void) {", "truncated": True, "cursor": {"next": 1}},
                1: {"addr": "0x140001000", "code": "  return 0;\n}", "truncated": True, "cursor": {"done": True}},
            }
            cli_dec_dir = os.path.join(tmp, "cli-paged-dec")
            with mock.patch.object(client, "export_funcs", side_effect=ida_helper.IDAError("unavail")), \
                    mock.patch.object(client, "decompile", side_effect=lambda a, **kw: {"data": dec_pages[kw.get("offset", 0)], "truncated": False}):
                p_exp = ida_helper.export_database(client, output=cli_dec_dir, include_disasm=False)
            self.assertEqual(0, p_exp["failed"])
            full_c = ida_helper.read_export(cli_dec_dir, "main", artifact="c")["text"]
            self.assertIn("int main(void) {", full_c)
            self.assertIn("return 0;", full_c)

            b_dec_dir = os.path.join(tmp, "bridge-paged-dec")
            with mock.patch.object(
                bridge, "_ida_call_tool",
                side_effect=lambda ep, tn, args=None, **kw: (
                    (_ for _ in ()).throw(bridge._IdaFailure("unavail", "IDA_ERROR"))
                    if tn == "export_funcs"
                    else (
                        {"data": dec_pages[(args or {}).get("offset", 0)], "truncated": False}
                        if tn == "decompile"
                        else orig_call(ep, tn, args, **kw)
                    )
                ),
            ):
                bc, bf = bridge._ida_run_mcp_export(
                    f"http://127.0.0.1:{srv.port}/mcp",
                    {"allow_remote": False, "allow_unsafe": False},
                    b_dec_dir, "sample.exe", state.md5, [], 10, False,
                )
            self.assertEqual((1, 0), (bc, bf))
            b_full_c = Path(b_dec_dir, "main.c").read_text(encoding="utf-8")
            self.assertIn("int main(void) {", b_full_c)
            self.assertIn("return 0;", b_full_c)

            # 4. Proactive: payload-level truncated=True preserved on decompile, same-origin download check,
            #    sync list_funcs fetch_full + IDA_TRUNCATED, ida-to-ghidra error propagation, and TableFormatter.
            class _PayloadTruncClient:
                def decompile(self, target, **kw):
                    return {"data": {"addr": "0x1", "code": "// long...", "truncated": True}, "truncated": False}

            with mock.patch("ghydra.cli.ida._client", return_value=(_PayloadTruncClient(), {})):
                rj = runner.invoke(cli, ["--json", "ida", "decompile", "0x1"])
                self.assertEqual(0, rj.exit_code, rj.output)
                self.assertIs(json.loads(rj.output)["data"]["truncated"], True)

            with self.assertRaises(ida_helper.IDAError) as xo:
                client.download_output("http://127.0.0.1:8192/output/other.json")
            self.assertEqual("IDA_TRUNCATED", xo.exception.code)
            with self.assertRaises(ida_helper.IDAError) as pt:
                client.download_output("/output/../etc/passwd")
            self.assertEqual("IDA_TRUNCATED", pt.exception.code)

            with mock.patch.object(
                bridge, "_ida_post",
                return_value={
                    "content": [{"type": "text", "text": '{"data": []}'}],
                    "_meta": {"ida_mcp": {"output_truncated": True, "download_url": f"http://127.0.0.1:{srv.port + 1}/output/x.json"}},
                },
            ):
                with self.assertRaises(bridge._IdaFailure) as bxo:
                    bridge._ida_call_tool(f"http://127.0.0.1:{srv.port}/mcp", "list_funcs", {}, fetch_full=True)
                self.assertEqual("IDA_TRUNCATED", bxo.exception.code)

            # Truncated list_funcs in sync raises IDA_TRUNCATED rather than syncing a partial list.
            with mock.patch.object(client, "functions", return_value={"data": {"data": []}, "truncated": True}):
                class _DummyGhidra:
                    def get(self, ep, params=None):
                        if ep == "program":
                            return {"success": True, "result": {"executablePath": state.input_path, "executableMD5": state.md5, "imageBase": "10000000"}}
                        return {"success": True, "result": []}

                with self.assertRaises(ida_helper.IDAError) as st_exc:
                    ida_helper.sync_annotations(_DummyGhidra(), client, direction="ghidra-to-ida")
                self.assertEqual("IDA_TRUNCATED", st_exc.exception.code)

            # TableFormatter renders sync failures tag + full >100 export index rows.
            tf = TableFormatter(use_colors=False)
            sync_txt = tf.format_ida({
                "kind": "sync",
                "data": {
                    "direction": "ida-to-ghidra", "applied": True,
                    "summary": {"matched_functions": 1, "renames": 1, "comments": 0, "signatures": 0, "conflicts": 0},
                    "results": {
                        "renames": [{"addr": "0x1000", "ok": False, "error": "ghidra locked"}],
                        "comments": [], "signatures": [],
                        "applied_renames": 0, "applied_comments": 0, "applied_signatures": 0,
                        "failed": 1, "truncated": True,
                    },
                },
            })
            self.assertIn("applied with failures", sync_txt)
            self.assertIn("ghidra locked", sync_txt)
            self.assertIn("truncated; mutation output limit reached", sync_txt)

            idx_rows = [{"addr": f"0x{i:x}", "name": f"fn_{i}", "file_c": f"fn_{i}.c", "file_asm": None} for i in range(130)]
            idx_txt = tf.format_ida({"kind": "export_read", "data": {"artifact": "index", "records": idx_rows}})
            self.assertIn("fn_129", idx_txt)

    def test_round13_report_truncation_and_cursor_continuations(self):
        from ghydra import report as report_mod
        from ghydra.formatters.table_formatter import TableFormatter

        # 1. report.collect_ida & report.collect_ida_code & report.render_markdown handle pagination & truncation.
        class _PagedReportClient:
            endpoint = "http://127.0.0.1:13337/mcp"

            def __init__(self, *, unresolved_trunc=False):
                self.unresolved_trunc = unresolved_trunc
                self.seen = []

            def health(self, require_idle=False):
                return {"status": "ok", "hexrays_ready": True, "input_path": "sample.exe", "imagebase": "0x140000000"}

            def metadata(self):
                return {"module": "sample.exe", "path": "sample.exe", "md5": "11" * 16, "base": "0x140000000"}

            def functions(self, *, offset=0, count=100, filter_pattern="", fetch_full=False):
                self.seen.append(("functions", offset, count, fetch_full))
                return {
                    "data": {"data": [{"addr": "0x140001000", "name": "main", "size": "0x20"}], "next_offset": 1, "total": 5},
                    "truncated": self.unresolved_trunc,
                    "download_url": "/output/fns-r13.json" if self.unresolved_trunc else None,
                }

            def decompile(self, target, *, include_addresses=True, max_lines=500, offset=0, fetch_full=False):
                self.seen.append(("decompile", target, max_lines, offset, fetch_full))
                if self.unresolved_trunc:
                    return {
                        "data": {"addr": target, "code": "// preview only", "truncated": True, "cursor": {"next": 500}, "total_lines": 1200},
                        "truncated": True,
                        "download_url": "/output/dec-r13.json",
                    }
                if offset == 0:
                    return {
                        "data": {"addr": target, "code": "int main(void) {", "truncated": True, "cursor": {"next": 1}, "total_lines": 2},
                        "truncated": False,
                    }
                return {
                    "data": {"addr": target, "code": "  return 0;\n}", "truncated": True, "cursor": {"done": True}, "total_lines": 2},
                    "truncated": False,
                }

        ghidra_payload = {
            "program": {"name": "sample.exe", "executablePath": "sample.exe", "executableMD5": "11" * 16, "imageBase": "10000000"},
            "functions": [{"address": "10001000", "name": "main"}],
            "segments": [],
            "imports": [],
            "strings": [],
        }
        chosen = [{"address": "10001000", "name": "main", "kuna_size": 0, "signature": ""}]
        req = report_mod.ReportRequest(binary="sample.exe", with_ida=True, ida_config={"enabled": True})

        paged_client = _PagedReportClient(unresolved_trunc=False)
        with mock.patch("ghydra.ida.resolve_client", return_value=(paged_client, {"enabled": True})):
            ida_data = report_mod.collect_ida(ghidra_payload, req)
        self.assertTrue(ida_data["enabled"])
        self.assertIs(ida_data["functions_truncated"], True)
        self.assertEqual(1, ida_data["functions_next_offset"])
        self.assertIn(("functions", 0, req.max_functions, True), paged_client.seen)

        full_recs = report_mod.collect_ida_code(ida_data, chosen, limit=5)
        self.assertEqual(1, len(full_recs))
        self.assertIs(full_recs[0]["truncated"], False)
        self.assertIn("int main(void) {", full_recs[0]["code"])
        self.assertIn("return 0;", full_recs[0]["code"])
        self.assertIn(("decompile", "0x140001000", 5000, 0, True), paged_client.seen)
        self.assertIn(("decompile", "0x140001000", 5000, 1, True), paged_client.seen)

        trunc_client = _PagedReportClient(unresolved_trunc=True)
        with mock.patch("ghydra.ida.resolve_client", return_value=(trunc_client, {"enabled": True})):
            trunc_ida = report_mod.collect_ida(ghidra_payload, req)
        trunc_recs = report_mod.collect_ida_code(trunc_ida, chosen, limit=5)
        self.assertEqual(1, len(trunc_recs))
        self.assertIs(trunc_recs[0]["truncated"], True)
        self.assertEqual("/output/dec-r13.json", trunc_recs[0]["download_url"])
        self.assertEqual(500, trunc_recs[0]["next_offset"])
        self.assertEqual(1200, trunc_recs[0]["total_lines"])

        md = report_mod.render_markdown({
            "binary": "sample.exe",
            "ghidra": ghidra_payload,
            "kuna": {"enabled": False, "errors": []},
            "comparison": {},
            "functions": chosen,
            "decompiled": [],
            "kuna_code": [],
            "ida": {k: v for k, v in trunc_ida.items() if k != "_client"},
            "ida_code": trunc_recs,
            "ida_comparison": {},
            "annotations": {"annotations": []},
        })
        self.assertIn("IDA function listing was truncated", md)
        self.assertIn("Hex-Rays decompilation is truncated", md)
        self.assertIn("/output/dec-r13.json", md)
        self.assertIn("next_offset=500", md)

        # 2. Cursor continuations render in bridge `_render_tool_output`, `format_ida_result`, and `TableFormatter`.
        dis_txt = bridge._render_tool_output(
            {"success": True, "result": {
                "addr": "0x140001000",
                "asm": {"name": "main", "lines": [{"addr": "140001000", "instruction": "push rbp"}]},
                "cursor": {"next": 200},
            }},
            "ida_disasm",
            {"ida_port": 13337},
        )
        self.assertIn("(partial", dis_txt)
        self.assertIn("Next offset: 200", dis_txt)
        self.assertIn('Next: ida_disasm(target="0x140001000", offset=200, ida_port=13337)', dis_txt)

        dec_txt = bridge._render_tool_output(
            {"success": True, "result": {
                "addr": "0x140001000",
                "code": "int main(void) {",
                "cursor": {"next": 500},
            }},
            "ida_decompile",
            {},
        )
        self.assertIn("(partial)", dec_txt)
        self.assertIn("Next offset: 500", dec_txt)
        self.assertIn('Next: ida_decompile(target="0x140001000", offset=500)', dec_txt)

        str_txt = bridge._render_tool_output(
            {"success": True, "result": {
                "matches": [{"addr": "0x1", "string": "hi"}],
                "cursor": {"next": 100, "cancelled": True},
            }},
            "ida_strings",
            {"pattern": "hi"},
        )
        self.assertIn("Next offset: 100", str_txt)
        self.assertIn("query cancelled early", str_txt)
        self.assertIn('Next: ida_strings(pattern="hi", offset=100)', str_txt)

        str_empty_txt = bridge._render_tool_output(
            {"success": True, "result": {"matches": [], "cursor": {"next": 50, "cancelled": True}}},
            "ida_strings",
            {},
        )
        self.assertIn("No matching IDA strings.", str_empty_txt)
        self.assertIn("Next offset: 50", str_empty_txt)
        self.assertIn('Next: ida_strings(offset=50)', str_empty_txt)

        xr_txt = bridge._render_tool_output(
            {"success": True, "result": {
                "target": "0x140001000",
                "xrefs": [{"direction": "to", "type": "code", "addr": "0x2"}],
                "next_offset": 50,
            }},
            "ida_xrefs",
            {},
        )
        self.assertIn("Next offset: 50", xr_txt)
        self.assertIn('Next: ida_xrefs(target="0x140001000", offset=50)', xr_txt)

        fn_txt = bridge._render_tool_output(
            {"success": True, "result": {
                "data": [{"addr": "0x1", "name": "f0", "size": "0x10"}],
                "next_offset": 200,
            }},
            "ida_functions",
            {"filter_pattern": "f0"},
        )
        self.assertIn("Next offset: 200", fn_txt)
        self.assertIn('Next: ida_functions(offset=200, filter_pattern="f0")', fn_txt)

        tf = TableFormatter(use_colors=False)
        for kind, payload, needle in (
            ("disasm", {"addr": "0x1", "asm": {"lines": [{"addr": "1", "instruction": "ret"}]}, "cursor": {"next": 200}}, "--offset 200"),
            ("decompile", {"addr": "0x1", "code": "void f(){}", "cursor": {"next": 500}}, "--offset 500"),
            ("strings", {"matches": [{"addr": "0x2", "string": "s"}], "cursor": {"next": 100}}, "--offset 100"),
            ("xrefs", {"target": "0x1", "xrefs": [{"direction": "to", "type": "code", "addr": "0x3"}], "next_offset": 50}, "--offset 50"),
            ("functions", {"data": [{"addr": "0x1", "name": "f0", "size": "4"}], "next_offset": 200}, "--offset 200"),
        ):
            out_tbl = tf.format_ida({"kind": kind, "data": payload})
            self.assertIn("Next offset:", out_tbl, f"{kind}: {out_tbl}")
            self.assertIn(needle, out_tbl, f"{kind}: {out_tbl}")

    def test_round14_xref_continuation_filters_and_cancelled_cursor_pagination(self):
        from ghydra import report as report_mod

        # 1. `Next:` continuation hints preserve all non-default filter/limit/option parameters
        #    and render valid Python booleans (`True` / `False`).
        xref_txt = bridge._render_tool_output(
            {"success": True, "result": {
                "target": "0x140001000",
                "xrefs": [{"direction": "to", "type": "code", "addr": "0x140002000"}],
                "next_offset": 50,
            }},
            "ida_xrefs",
            {"target": "0x140001000", "direction": "to", "xref_type": "code", "limit": 25, "fetch_full": True, "ida_port": 13337},
        )
        self.assertIn(
            'Next: ida_xrefs(target="0x140001000", direction="to", xref_type="code", limit=25, offset=50, fetch_full=True, ida_port=13337)',
            xref_txt,
        )

        dec_txt = bridge._render_tool_output(
            {"success": True, "result": {"addr": "0x140001000", "code": "void f(){}", "cursor": {"next": 50}}},
            "ida_decompile",
            {"target": "0x140001000", "include_addresses": False, "max_lines": 50},
        )
        self.assertIn('Next: ida_decompile(target="0x140001000", include_addresses=False, max_lines=50, offset=50)', dec_txt)

        dis_txt = bridge._render_tool_output(
            {"success": True, "result": {
                "addr": "0x140001000",
                "asm": {"name": "main", "lines": [{"addr": "140001000", "instruction": "ret"}]},
                "cursor": {"next": 50},
            }},
            "ida_disasm",
            {"target": "0x140001000", "max_instructions": 50},
        )
        self.assertIn('Next: ida_disasm(target="0x140001000", max_instructions=50, offset=50)', dis_txt)

        str_txt = bridge._render_tool_output(
            {"success": True, "result": {"matches": [{"addr": "0x1", "string": "secret"}], "cursor": {"next": 20}}},
            "ida_strings",
            {"pattern": "secret", "limit": 20},
        )
        self.assertIn('Next: ida_strings(pattern="secret", limit=20, offset=20)', str_txt)

        fn_txt = bridge._render_tool_output(
            {"success": True, "result": {"data": [{"addr": "0x1", "name": "sub_1", "size": "4"}], "next_offset": 50}},
            "ida_functions",
            {"count": 50, "filter_pattern": "sub_"},
        )
        self.assertIn('Next: ida_functions(offset=50, count=50, filter_pattern="sub_")', fn_txt)

        # 2. Report `collect_ida_code` & `render_markdown` detect a cancelled terminal decompile page
        #    with no advancing cursor (`cursor={"cancelled": True}`) and preserve `next_offset=500`.
        class _CancelledReportClient:
            def decompile(self, target, *, include_addresses=True, max_lines=500, offset=0, fetch_full=False):
                if offset == 0:
                    return {"data": {"addr": target, "code": "int main(void) {", "cursor": {"next": 500}, "total_lines": 1000}, "truncated": False}
                return {"data": {"addr": target, "code": "", "cursor": {"cancelled": True}, "total_lines": 1000}, "truncated": False}

        ida_data = {
            "enabled": True,
            "endpoint": "http://127.0.0.1:13337/mcp",
            "health": {"hexrays_ready": True},
            "metadata": {"module": "sample.exe", "md5": "11" * 16},
            "correlation": {"ghidra_image_base": "0x10000000", "ida_image_base": "0x140000000", "delta": "0x130000000"},
            "_client": _CancelledReportClient(),
        }
        chosen = [{"address": "10001000", "name": "main", "kuna_size": 0, "signature": ""}]
        recs = report_mod.collect_ida_code(ida_data, chosen, limit=5)
        self.assertEqual(1, len(recs))
        self.assertIs(recs[0]["truncated"], True)
        self.assertEqual(500, recs[0]["next_offset"])

        md = report_mod.render_markdown({
            "binary": "sample.exe",
            "ghidra": {"program": {"name": "sample.exe"}, "functions": [], "segments": [], "imports": [], "strings": []},
            "kuna": {"enabled": False, "errors": []},
            "comparison": {},
            "functions": chosen,
            "decompiled": [],
            "kuna_code": [],
            "ida": {k: v for k, v in ida_data.items() if k != "_client"},
            "ida_code": recs,
            "ida_comparison": {},
            "annotations": {"annotations": []},
        })
        self.assertIn("Hex-Rays decompilation is truncated", md)
        self.assertIn("next_offset=500", md)

        # 3. Exporter helpers & bridge MCP exporter mark cancelled terminal pages truncated & un-reusable.
        state = _FakeIDAState()
        state.functions_list = [{"addr": "0x140001000", "name": "main", "size": "0x10"}]
        with _ServerFixture(state) as srv, tempfile.TemporaryDirectory() as tmp:
            client = ida_helper.Client(port=srv.port)
            with mock.patch.object(
                client, "decompile",
                side_effect=[
                    {"data": {"addr": "0x140001000", "code": "int main() {", "cursor": {"next": 1}}, "truncated": False},
                    {"data": {"addr": "0x140001000", "code": "", "cursor": {"cancelled": True}}, "truncated": False},
                ],
            ):
                code, c_trunc = ida_helper._fetch_full_decompile_code(client, "0x140001000")
            self.assertEqual("int main() {", code)
            self.assertIs(c_trunc, True)

            with mock.patch.object(
                client, "disasm",
                side_effect=[
                    {"data": {"addr": "0x140001000", "asm": {"lines": [{"addr": "140001000", "instruction": "nop"}]}, "cursor": {"next": 1}}, "truncated": False},
                    {"data": {"addr": "0x140001000", "asm": {"lines": []}, "cursor": {"cancelled": True}}, "truncated": False},
                ],
            ):
                asm_lines, a_trunc = ida_helper._fetch_full_disasm_lines(client, "0x140001000")
            self.assertEqual(["0x140001000: nop"], asm_lines)
            self.assertIs(a_trunc, True)

            orig_call = bridge._ida_call_tool
            b_dest = os.path.join(tmp, "b-cancelled")

            def _cancel_bridge_tool(endpoint, tool_name, args=None, **kw):
                if tool_name == "export_funcs":
                    raise bridge._IdaFailure("unavail", "IDA_ERROR")
                if tool_name == "decompile":
                    off = (args or {}).get("offset", 0)
                    if off == 0:
                        return {"data": {"addr": "0x140001000", "code": "int main() {", "cursor": {"next": 1}}, "truncated": False}
                    return {"data": {"addr": "0x140001000", "code": "", "cursor": {"cancelled": True}}, "truncated": False}
                if tool_name == "disasm":
                    off = (args or {}).get("offset", 0)
                    if off == 0:
                        return {"data": {"addr": "0x140001000", "asm": {"lines": [{"addr": "140001000", "instruction": "nop"}]}, "cursor": {"next": 1}}, "truncated": False}
                    return {"data": {"addr": "0x140001000", "asm": {"lines": []}, "cursor": {"cancelled": True}}, "truncated": False}
                return orig_call(endpoint, tool_name, args, **kw)

            with mock.patch.object(bridge, "_ida_call_tool", side_effect=_cancel_bridge_tool):
                cnt, failed = bridge._ida_run_mcp_export(
                    f"http://127.0.0.1:{srv.port}/mcp",
                    {"allow_remote": False, "allow_unsafe": False},
                    b_dest, "sample.exe", state.md5, [], 10, True,
                )
            self.assertEqual((1, 1), (cnt, failed))
            st = bridge._ida_export_state(b_dest)
            self.assertIs(st["c_complete"], False)
            self.assertIs(st["include_disasm"], False)
            rec = json.loads(Path(b_dest, "index.jsonl").read_text(encoding="utf-8").strip())
            self.assertIs(rec.get("c_truncated"), True)
            self.assertIs(rec.get("asm_truncated"), True)

    def test_round15_cancelled_hydration_direct_page_sync_and_cursor_pagination(self):
        """Cover Round-15 cancelled/empty disasm hydration, direct-page list_funcs sync, and cursor pagination."""
        from ghydra import report as report_mod

        state = _FakeIDAState()
        state.functions_list = [{"addr": "0x140001000", "name": "sub_140001000", "size": "0x10"}]

        class _GhidraCommentClient:
            def get(self, endpoint, params=None):
                if endpoint in ("program", "/program"):
                    return {"success": True, "result": {
                        "name": "sample.exe", "executablePath": state.input_path,
                        "executableMD5": state.md5, "imageBase": "10000000",
                    }}
                if endpoint == "functions":
                    return {"success": True, "result": [
                        {"address": "10001000", "name": "renamed_in_ghidra"},
                    ]}
                if endpoint == "functions/0x10001000":
                    return {"success": True, "result": {
                        "address": "10001000",
                        "comment": "ghidra note",
                        "signature": "int __stdcall renamed_in_ghidra(int a)",
                    }}
                return {"success": True, "result": {}}

        with _ServerFixture(state) as srv:
            g_client = _GhidraCommentClient()
            i_client = ida_helper.Client(port=srv.port)
            endpoint = f"http://127.0.0.1:{srv.port}/mcp"
            settings = {"allow_remote": False, "allow_unsafe": False}

            # 1a. Finding 1: empty cancelled disasm hydration (truncated=False, cursor.cancelled=True)
            #     must mark _comment_unknown and MUST NOT schedule/apply comment writes when overwrite_named=False.
            # 1b. Finding 2: direct-page list_funcs {"data": [...]} yields matched_functions=1 in bridge ida_sync.
            cli_comment_writes = []
            bridge_comment_writes = []
            bridge_rename_writes = []

            def _cancelled_disasm(target, **kw):
                return {"data": {"addr": target, "asm": {"lines": []}, "cursor": {"cancelled": True, "done": False}}, "truncated": False}

            with mock.patch.object(i_client, "functions", return_value={"data": {"data": [dict(fn) for fn in state.functions_list], "next_offset": None, "total": 1}, "truncated": False}), \
                    mock.patch.object(i_client, "disasm", side_effect=_cancelled_disasm), \
                    mock.patch.object(i_client, "rename_functions", return_value={"data": {"func": [{"addr": "0x140001000", "ok": True}], "summary": {"ok": 1, "failed": 0}}, "truncated": False}), \
                    mock.patch.object(i_client, "set_comments", side_effect=lambda items, **kw: (cli_comment_writes.append(items), {"data": items, "truncated": False})[1]):
                cli_res = ida_helper.sync_annotations(
                    g_client, i_client, direction="ghidra-to-ida",
                    include_comments=True, overwrite_named=False, apply=True,
                )
            self.assertEqual(1, cli_res["matched_functions"])
            self.assertEqual(1, len(cli_res["renames"]))
            self.assertEqual([], cli_res["comments"])
            self.assertEqual([], cli_comment_writes)
            self.assertTrue(any(
                c.get("kind") == "comment" and c.get("reason") == "destination_unhydrated"
                for c in cli_res["conflicts"]
            ))

            # Empty lines without cursor also fail closed.
            with mock.patch.object(i_client, "functions", return_value={"data": {"data": [dict(fn) for fn in state.functions_list], "next_offset": None, "total": 1}, "truncated": False}), \
                    mock.patch.object(i_client, "disasm", return_value={"data": {"addr": "0x140001000", "asm": {"lines": []}}, "truncated": False}), \
                    mock.patch.object(i_client, "set_comments", side_effect=lambda items, **kw: (cli_comment_writes.append(items), {"data": items, "truncated": False})[1]):
                cli_empty_res = ida_helper.sync_annotations(
                    g_client, i_client, direction="ghidra-to-ida",
                    include_comments=True, overwrite_named=False, apply=False,
                )
            self.assertEqual([], cli_empty_res["comments"])
            self.assertTrue(any(
                c.get("kind") == "comment" and c.get("reason") == "destination_unhydrated"
                for c in cli_empty_res["conflicts"]
            ))

            # Normal multi-instruction disasm with 1 line (no comments) and cursor={"next": 1} STILL plans comment writes.
            with mock.patch.object(i_client, "functions", return_value={"data": {"data": [dict(fn) for fn in state.functions_list], "next_offset": None, "total": 1}, "truncated": False}), \
                    mock.patch.object(i_client, "disasm", return_value={"data": {"addr": "0x140001000", "asm": {"lines": [{"addr": "140001000", "instruction": "push rbp"}]}, "cursor": {"next": 1}}, "truncated": False}):
                cli_ok_res = ida_helper.sync_annotations(
                    g_client, i_client, direction="ghidra-to-ida",
                    include_comments=True, overwrite_named=False, apply=False,
                )
            self.assertEqual(1, len(cli_ok_res["comments"]))
            self.assertEqual("ghidra note", cli_ok_res["comments"][0]["comment"])

            def _bridge_direct_page_and_cancelled_disasm(ep, tool_name, args=None, **kw):
                if tool_name == "server_health":
                    return {"data": {"status": "ok", "input_path": state.input_path, "imagebase": state.imagebase}}
                if tool_name == "list_funcs":
                    return {"data": {"data": [dict(fn) for fn in state.functions_list], "next_offset": None, "total": 1}, "truncated": False}
                if tool_name == "disasm":
                    return {"data": {"addr": (args or {}).get("addr"), "asm": {"lines": []}, "cursor": {"cancelled": True, "done": False}}, "truncated": False}
                if tool_name == "rename":
                    bridge_rename_writes.append(args)
                    return {"data": {"func": [{"addr": "0x140001000", "ok": True}], "summary": {"ok": 1, "failed": 0}}, "truncated": False}
                if tool_name == "set_comments":
                    bridge_comment_writes.append(args)
                    return {"data": [{"addr": "0x140001000", "ok": True}], "truncated": False}
                return {"data": {}}

            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, params=None: g_client.get(ep, params)), \
                    mock.patch.object(bridge, "_ida_read_resource", return_value={"module": "sample.exe", "md5": state.md5, "base": state.imagebase}), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_bridge_direct_page_and_cancelled_disasm):
                b_res = bridge.ida_sync.__wrapped__(
                    direction="ghidra-to-ida", include_comments=True,
                    overwrite_named=False, apply=True, ida_port=srv.port,
                )
            self.assertTrue(b_res["success"], b_res)
            self.assertEqual(1, b_res["result"]["matched_functions"])
            self.assertEqual(1, b_res["result"]["results"]["applied_renames"])
            self.assertEqual([], b_res["result"]["comments"])
            self.assertEqual(1, len(bridge_rename_writes))
            self.assertEqual([], bridge_comment_writes)
            self.assertTrue(any(
                c.get("kind") == "comment" and c.get("reason") == "destination_unhydrated"
                for c in b_res["result"]["conflicts"]
            ))

            # Flat row list and result-wrapped single page normalize without losing rows.
            self.assertEqual(
                {"data": [{"addr": "0x140001000", "name": "fn"}]},
                ida_sync_core.normalize_page_payload([{"addr": "0x140001000", "name": "fn"}], item_key="data"),
            )
            self.assertEqual(
                {"data": [{"addr": "0x140001000", "name": "fn"}], "total": 1, "truncated": True},
                ida_sync_core.normalize_page_payload({"result": {"data": [{"addr": "0x140001000", "name": "fn"}], "total": 1}, "truncated": True}),
            )

            # 2. Proactive: list_funcs cancelled cursor / payload-level truncated fails sync with IDA_TRUNCATED.
            for bad_list in (
                {"data": {"data": [dict(fn) for fn in state.functions_list], "cursor": {"cancelled": True}}, "truncated": False},
                {"data": {"data": [dict(fn) for fn in state.functions_list], "truncated": True}, "truncated": False},
            ):
                with mock.patch.object(i_client, "functions", return_value=bad_list):
                    with self.assertRaises(ida_helper.IDAError) as ctx_cli:
                        ida_helper.sync_annotations(g_client, i_client, direction="ghidra-to-ida")
                    self.assertEqual("IDA_TRUNCATED", ctx_cli.exception.code)
                with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                        mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                        mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, params=None: g_client.get(ep, params)), \
                        mock.patch.object(bridge, "_ida_read_resource", return_value={"module": "sample.exe", "md5": state.md5, "base": state.imagebase}), \
                        mock.patch.object(bridge, "_ida_call_tool", side_effect=lambda ep, tool_name, args=None, **kw: (
                            {"data": {"status": "ok", "input_path": state.input_path, "imagebase": state.imagebase}}
                            if tool_name == "server_health" else bad_list
                        )):
                    b_bad = bridge.ida_sync.__wrapped__(direction="ghidra-to-ida", ida_port=srv.port)
                self.assertFalse(b_bad["success"])
                self.assertEqual("IDA_TRUNCATED", b_bad["error"]["code"])

            # 3. Proactive: cancelled export_funcs(prototypes) marks _signature_unknown on both CLI and bridge.
            with mock.patch.object(i_client, "functions", return_value={"data": {"data": [dict(fn) for fn in state.functions_list], "total": 1}, "truncated": False}), \
                    mock.patch.object(i_client, "export_funcs", return_value={"data": {"functions": [], "cursor": {"cancelled": True}}, "truncated": False}):
                cli_sig_res = ida_helper.sync_annotations(
                    g_client, i_client, direction="ghidra-to-ida",
                    include_comments=False, include_signatures=True, overwrite_named=False, apply=False,
                )
            self.assertEqual([], cli_sig_res["signatures"])
            self.assertTrue(any(
                c.get("kind") == "signature" and c.get("reason") == "destination_unhydrated"
                for c in cli_sig_res["conflicts"]
            ))

            def _bridge_cancelled_sig(ep, tool_name, args=None, **kw):
                if tool_name == "server_health":
                    return {"data": {"status": "ok", "input_path": state.input_path, "imagebase": state.imagebase}}
                if tool_name == "list_funcs":
                    return {"data": {"data": [dict(fn) for fn in state.functions_list], "total": 1}, "truncated": False}
                if tool_name == "export_funcs":
                    return {"data": {"functions": [], "cursor": {"cancelled": True}}, "truncated": False}
                return {"data": {}}

            with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False), \
                    mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                    mock.patch.object(bridge, "safe_get", side_effect=lambda p, ep, params=None: g_client.get(ep, params)), \
                    mock.patch.object(bridge, "_ida_read_resource", return_value={"module": "sample.exe", "md5": state.md5, "base": state.imagebase}), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=_bridge_cancelled_sig):
                b_sig_res = bridge.ida_sync.__wrapped__(
                    direction="ghidra-to-ida", include_comments=False, include_signatures=True,
                    overwrite_named=False, apply=False, ida_port=srv.port,
                )
            self.assertEqual([], b_sig_res["result"]["signatures"])
            self.assertTrue(any(
                c.get("kind") == "signature" and c.get("reason") == "destination_unhydrated"
                for c in b_sig_res["result"]["conflicts"]
            ))

            # 4. Proactive: list_funcs cursor={"done": False, "next": 1} paginates in both CLI & bridge collectors,
            #    while cursor={"done": False} (no next) raises IDA_TRUNCATED.
            def _paged_cursor_funcs(offset=0, count=100, filter_pattern="", fetch_full=False):
                if offset == 0:
                    return {"data": {"data": [{"addr": "0x140001000", "name": "f0"}], "cursor": {"done": False, "next": 1}, "total": 2}, "truncated": False}
                return {"data": {"data": [{"addr": "0x140001010", "name": "f1"}], "cursor": {"done": True}, "total": 2}, "truncated": False}

            with mock.patch.object(i_client, "functions", side_effect=_paged_cursor_funcs):
                c_sel, c_tot, c_comp = ida_helper._collect_mcp_export_functions(i_client, [], 10)
            self.assertEqual(["f0", "f1"], [f["name"] for f in c_sel])
            self.assertEqual(2, c_tot)
            self.assertTrue(c_comp)

            with mock.patch.object(
                bridge, "_ida_call_tool",
                side_effect=lambda ep, tool, args=None, **kw: _paged_cursor_funcs(offset=(args or {}).get("queries", {}).get("offset", 0)),
            ):
                b_sel, b_tot, b_comp = bridge._ida_collect_mcp_export_functions(endpoint, settings, [], 10)
            self.assertEqual(["f0", "f1"], [f["name"] for f in b_sel])
            self.assertEqual(2, b_tot)
            self.assertTrue(b_comp)

            with mock.patch.object(i_client, "functions", return_value={"data": {"data": [{"addr": "0x140001000", "name": "f0"}], "cursor": {"done": False}}, "truncated": False}):
                with self.assertRaises(ida_helper.IDAError) as ctx_inc:
                    ida_helper._collect_mcp_export_functions(i_client, [], 10)
                self.assertEqual("IDA_TRUNCATED", ctx_inc.exception.code)

            with mock.patch.object(
                bridge, "_ida_call_tool",
                return_value={"data": {"data": [{"addr": "0x140001000", "name": "f0"}], "cursor": {"done": False}}, "truncated": False},
            ):
                with self.assertRaises(bridge._IdaFailure) as ctx_binc:
                    bridge._ida_collect_mcp_export_functions(endpoint, settings, [], 10)
                self.assertEqual("IDA_TRUNCATED", ctx_binc.exception.code)

            # 5. Proactive: format_ida_result handles legacy xrefs payload without resolved_addr/target
            #    and report.collect_ida propagates payload-level functions truncated=True.
            xref_txt = bridge.format_ida_result({"success": True, "result": {
                "addr": "0x140001000",
                "xrefs": [{"direction": "to", "type": "code", "from": "0x140002000", "fn": {"name": "caller"}}],
                "next_offset": 50,
            }})
            self.assertIn("Next offset: 50", xref_txt)
            self.assertIn('Next: ida_xrefs(target="0x140001000", offset=50)', xref_txt)

            with mock.patch.object(i_client, "functions", return_value={"data": {"data": state.functions_list, "truncated": True}, "truncated": False}), \
                    mock.patch.object(ida_helper, "resolve_client", return_value=(i_client, {})):
                rep_ida = report_mod.collect_ida(
                    {"program": {"executablePath": state.input_path, "executableMD5": state.md5, "imageBase": "10000000"}},
                    report_mod.ReportRequest(binary=state.input_path),
                )
            self.assertTrue(rep_ida["functions_truncated"])

    def test_round16_recursive_hardening(self) -> None:
        from click.testing import CliRunner
        import bridge_mcp_hydra as bridge
        from ghydra import doctor as doctor_mod
        from ghydra import mcpconfig as mcpconfig_mod
        from ghydra import report as report_mod
        from ghydra.cli.mcp_config import mcp_config as mcp_config_cmd
        from ghydra.core import ida_sync as core_ida_sync
        from ghydra.formatters.table_formatter import TableFormatter
        from ghydra.target import TargetDescriptor

        # 1. Codex R16 Finding 1: omitted prototype entry marks _signature_unknown=True & addr=0 works
        client_stub = mock.MagicMock()
        client_stub.call_tool.return_value = {"data": {"format": "prototypes", "functions": []}}
        fn_zero = [{"address": "0x0", "addr": 0, "name": "reset_vec", "signature": None}]
        ida_helper._hydrate_ida_signatures(client_stub, fn_zero)
        self.assertTrue(fn_zero[0]["_signature_unknown"])
        actions_zero = core_ida_sync.plan_sync(
            "ghidra-to-ida",
            [{"address": "0x0", "name": "FUN_0", "signature": "void FUN_0(void)"}],
            fn_zero,
            0,
            0,
            include_signatures=True,
            overwrite_named=False,
        )
        self.assertEqual([], actions_zero["signatures"])

        # 2. Codex R16 Finding 2: wrapped result error list fails closed across MCP/report/export
        wrapped_err = {"result": [{"error": "query failed"}]}
        self.assertIn("query failed", ida_helper._extract_structured_error(wrapped_err) or "")
        self.assertIn("query failed", bridge._ida_extract_structured_error(wrapped_err) or "")
        bad_client = ida_helper.Client(url="http://127.0.0.1:13337/mcp")
        with mock.patch.object(bad_client, "call_tool", return_value={"data": {"result": [{"error": "query failed"}]}}):
            with self.assertRaises(ida_helper.IDAError):
                bad_client.functions()
            with self.assertRaises(ida_helper.IDAError):
                ida_helper._collect_mcp_export_functions(bad_client, [], 10)

        # Bridge ida_sync fail-closed on wrapped list_funcs error
        with mock.patch.object(bridge, "_ida_settings", return_value={"enabled": True, "allow_remote": False, "allow_unsafe": False, "host": "127.0.0.1", "port": 0, "url": ""}), \
                mock.patch.object(bridge, "_ida_select_endpoint", return_value=("http://127.0.0.1:13337/mcp", {"allow_remote": False, "allow_unsafe": False})), \
                mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                mock.patch.object(bridge, "_ida_read_metadata", return_value={"module": "t.exe", "md5": "aa" * 16, "base": "0x400000"}), \
                mock.patch.object(bridge, "safe_get", side_effect=lambda port, ep, params=None: (
                    {"success": True, "result": {"name": "t.exe", "executableMD5": "aa" * 16, "imageBase": "400000"}}
                    if ep == "program"
                    else {"success": True, "result": [{"address": "401000", "name": "sub_401000", "signature": "int f(void)"}]}
                )), \
                mock.patch.object(bridge, "_ida_call_tool", side_effect=[
                    {"data": {"status": "ok", "hexrays_ready": True}},
                    {"data": {"result": [{"error": "query failed"}]}},
                ]):
            out_err = bridge.ida_sync.__wrapped__(port=8192, include_signatures=True)
            self.assertFalse(out_err["success"])
            self.assertIn("query failed", out_err["error"]["message"])

        # 3. Codex R16 Finding 3: ASCII-only byte-bounded filenames in IDALIB_EXPORT_SCRIPT
        self.assertIn('re.sub(r"[^A-Za-z0-9._-]+", "_"', core_ida_sync.IDALIB_EXPORT_SCRIPT)
        self.assertIn("os.replace", core_ida_sync.IDALIB_EXPORT_SCRIPT)
        cjk_name = "\u6f22\u5b57" * 100
        cleaned = "".join(
            c if ("A" <= c <= "Z" or "a" <= c <= "z" or "0" <= c <= "9" or c in "._-") else "_"
            for c in f"0x1000_{cjk_name}"
        ).strip("._-")
        if len(cleaned) > 120:
            cleaned = f"{cleaned[:111].rstrip('._-') or 'fn'}_deadbeef"
        self.assertLessEqual(len(cleaned.encode("utf-8")), 120)
        self.assertTrue(cleaned.isascii())

        # 4. URL validation (?ext=UNSAFE, bad port ValueError, wildcard normalization)
        for bad_url in (
            "http://127.0.0.1:13337/output/a.json?ext=unsafe",
            "http://127.0.0.1:notaport/mcp",
            "http://[::bad",
        ):
            with self.assertRaises(ida_helper.IDAError):
                ida_helper.validate_endpoint_url(bad_url)
            with self.assertRaises(bridge._IdaFailure):
                bridge._ida_validate_url(bad_url)
        self.assertIn("127.0.0.1:13337", ida_helper.validate_endpoint_url("http://0.0.0.0:13337/mcp"))
        self.assertIn("[::1]:13337", ida_helper.validate_endpoint_url("http://[::]:13337/mcp"))
        self.assertIn("127.0.0.1:13337", bridge._ida_validate_url("http://0.0.0.0:13337/mcp"))
        self.assertIn("[::1]:13337", bridge._ida_validate_url("http://[::]:13337/mcp"))

        # 5. download_output blocks redirects & path traversal
        c_dl = ida_helper.Client(url="http://127.0.0.1:13337/mcp")
        with mock.patch.object(ida_helper.requests, "get", return_value=mock.MagicMock(status_code=302, headers={"Location": "http://127.0.0.1:9999/secret"})) as mock_get:
            with self.assertRaises(ida_helper.IDAError):
                c_dl.download_output("/output/a.json")
            self.assertFalse(mock_get.call_args.kwargs.get("allow_redirects", True))
        with self.assertRaises(ida_helper.IDAError):
            c_dl.download_output("/output/%2e%2e/secret.json")

        # 6. select_instance binary_path works without NameError & verify_binary_identity keeps base=0
        inst = ida_helper.select_instance(
            [{"port": 13337, "url": "http://127.0.0.1:13337/mcp", "reachable": True, "metadata": {"path": "C:/opt/bin/app", "module": "app"}}],
            binary_path="C:\\opt\\bin\\app",
        )
        self.assertEqual(inst["port"], 13337)
        core_ida_sync.verify_binary_identity(
            {"executablePath": "/opt/bin/app", "imageBase": "0x0"},
            {"path": "/opt/bin/app", "base": 0},
        )

        # 7. Disasm inline `;` comments + _hydrate_ghidra_annotations plateComment & fail-closed
        self.assertEqual(core_ida_sync.extract_disasm_entry_comment({"lines": ["0x1: nop ; hello world"]}), "hello world")
        self.assertTrue(core_ida_sync.disasm_comment_hydration_incomplete({"data": [{"addr": "0x1", "error": "bad addr"}]}))

        class _ErrGhidra:
            def get(self, ep, params=None):
                return {"result": {"error": "missing"}}

        g_fn_err = {"address": "0x401000", "name": "f"}
        ida_helper._hydrate_ghidra_annotations(_ErrGhidra(), [{"ghidra_addr": "0x401000", "ghidra": g_fn_err}], include_comments=True, include_signatures=False)
        self.assertTrue(g_fn_err.get("_comment_unknown"))

        class _OkPlateGhidra:
            def get(self, ep, params=None):
                return {"result": {"plateComment": "kept plate", "signature": "int f(void)"}}

        g_fn_ok = {"address": "0x401000", "name": "f"}
        ida_helper._hydrate_ghidra_annotations(_OkPlateGhidra(), [{"ghidra_addr": "0x401000", "ghidra": g_fn_ok}], include_comments=True, include_signatures=True)
        self.assertEqual(g_fn_ok["comment"], "kept plate")
        self.assertEqual(g_fn_ok["signature"], "int f(void)")

        # 8. tally_ida_mutations unwrap + safe int
        _, ok_cnt, fail_cnt = core_ida_sync.tally_ida_mutations("rename", {"result": [{"ok": True}, {"error": "dup"}], "summary": {"ok": "1", "failed": "1"}}, 2)
        self.assertEqual((ok_cnt, fail_cnt), (1, 1))

        # 9. Empty 0-byte .streaming reclamation vs opaque sentinel preservation, export_covers None & resolve_export_record slug
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp) / "empty_marker_dir"
            troot.mkdir()
            (troot / ".streaming").write_text("", encoding="utf-8")
            marker_path, token = ida_helper._claim_export_marker(troot)
            self.assertTrue(marker_path.is_file())
            self.assertTrue(bool(token))

            ext_dir = Path(tmp) / "ext_marker_dir"
            ext_dir.mkdir()
            ext_marker = ext_dir / ".streaming"
            ext_marker.write_text("external\n", encoding="utf-8")
            with self.assertRaises(ida_helper.IDAError) as ext_exc:
                ida_helper._claim_export_marker(ext_dir)
            self.assertEqual("IDA_BUSY", ext_exc.exception.code)
            self.assertTrue(ext_marker.is_file())

            self.assertFalse(core_ida_sync.export_covers({"complete": False, "functions": 1, "max_functions": 1}, [], max_functions=None, include_disasm=False))
            rec, ambig = core_ida_sync.resolve_export_record([{"addr": "0x1000", "name": "f", "slug": "my-slug"}], "my-slug")
            self.assertIsNotNone(rec)
            self.assertEqual(rec["slug"], "my-slug")
            self.assertEqual([], ambig)

        # 10. TargetDescriptor hex parsing & sha256 verification
        with tempfile.NamedTemporaryFile("wb", delete=False) as tf:
            tf.write(b"MZtest")
            tpath = tf.name
        try:
            td_bad = TargetDescriptor.from_program_and_ida(
                {"executablePath": tpath, "executableMD5": "aa" * 16, "executableSHA256": "2" * 64, "imageBase": "10000000"},
                {"path": tpath, "md5": "aa" * 16, "sha256": "1" * 64, "base": "0x140000000"},
            )
            self.assertFalse(td_bad.same_binary())
            self.assertEqual(td_bad.image_base, 0x10000000)
        finally:
            os.unlink(tpath)

        # 11. doctor, mcpconfig, mcp-config --gateway --with-ida, report spaces/page2, formatter
        cfg_bad_port = type("Cfg", (), {"ida_section": lambda self: {"enabled": True, "port": 70000}})()
        doc_res_port = doctor_mod.check_ida(cfg_bad_port)
        self.assertEqual(doc_res_port.status, doctor_mod.STATUS_FAIL)
        cfg_bad_url = type("Cfg", (), {"ida_section": lambda self: {"enabled": True, "url": "http://127.0.0.1:notaport/mcp"}})()
        doc_res_url = doctor_mod.check_ida(cfg_bad_url)
        self.assertEqual(doc_res_url.status, doctor_mod.STATUS_FAIL)
        entry_p, reason_p = mcpconfig_mod.ida_entry({"enabled": True, "port": 70000})
        self.assertIsNone(entry_p)
        self.assertIn("invalid ida port", (reason_p or "").lower())
        entry_u, reason_u = mcpconfig_mod.ida_entry({"enabled": True, "url": "http://127.0.0.1:notaport/mcp"})
        self.assertIsNone(entry_u)
        self.assertTrue(bool(reason_u))

        runner = CliRunner()
        res_cli = runner.invoke(mcp_config_cmd, ["--gateway", "--with-ida"])
        self.assertNotEqual(res_cli.exit_code, 0)

        diff = report_mod.compare_ghidra_ida(
            {"functions": [{"address": "ram:10001000", "name": "f"}, {"address": "EXTERNAL:0001 foo", "name": "ext"}]},
            {"enabled": True, "correlation": {"ghidra_image_base": "0x10000000", "ida_image_base": "0x10000000"}, "functions": [{"addr": "0x10001000", "name": "f"}]},
        )
        self.assertEqual(diff["both_count"], 1)
        self.assertEqual([], diff["only_ghidra"])

        tfmt = TableFormatter(use_colors=False)
        rendered_call = bridge.format_ida_result({"success": True, "result": {"tool": "analyze", "data": {"ok": True}}}, tool="analyze")
        self.assertIn("analyze", rendered_call)
        rendered_asm = tfmt.format_ida({"kind": "disasm", "data": {"asm": {"lines": [{"addr": "0x1", "instruction": "nop"}], "cursor": {"next": 100}}}})
        self.assertIn("100", rendered_asm)

    def test_round17_recursive_hardening(self):
        from click.testing import CliRunner
        from ghydra import doctor as doctor_mod
        from ghydra import mcpconfig as mcpconfig_mod
        from ghydra import report as report_mod
        from ghydra.cli.main import cli as cli_main
        from ghydra.core import ida_sync as core_ida_sync
        from ghydra.formatters.table_formatter import TableFormatter
        from ghydra.target import TargetDescriptor, _function, _ghidra_int, _ghidra_space

        # 1. Codex R17 Finding 1: non-image / overlay / external spaces must NOT alias RAM image addresses
        self.assertEqual(core_ida_sync.parse_ea_with_space("bank1:00401000"), ("bank1", 0x401000))
        self.assertEqual(core_ida_sync.parse_ea_with_space("overlay::00401000"), ("overlay::", 0x401000))
        self.assertEqual(core_ida_sync.parse_ea_with_space("EXTERNAL:00000010"), ("EXTERNAL", 0x10))
        self.assertEqual(core_ida_sync.parse_ea_with_space("ram:00401000"), ("ram", 0x401000))
        self.assertIsNone(core_ida_sync.parse_ea("-0x10"))
        self.assertTrue(core_ida_sync.is_image_address_space(None))
        self.assertTrue(core_ida_sync.is_image_address_space("ram"))
        self.assertFalse(core_ida_sync.is_image_address_space("bank1"))
        self.assertFalse(core_ida_sync.is_image_address_space("overlay::"))
        self.assertFalse(core_ida_sync.is_image_address_space("EXTERNAL"))

        with self.assertRaises(ida_helper.IDAError):
            ida_helper.parse_address_int("bank1:00401000")
        with self.assertRaises(ida_helper.IDAError):
            ida_helper.ghidra_to_ida_address("overlay::00401000", 0x400000, 0x10000000)

        pairs = core_ida_sync.matched_pairs(
            [
                {"address": "ram:00401000", "name": "real_fn"},
                {"address": "bank1:00402000", "name": "banked_fn"},
                {"address": "overlay::00403000", "name": "overlay_fn"},
                {"address": "EXTERNAL:00404000", "name": "ext_fn"},
            ],
            [
                {"addr": "0x10001000", "name": "sub_10001000"},
                {"addr": "0x10002000", "name": "sub_10002000"},
                {"addr": "0x10003000", "name": "sub_10003000"},
                {"addr": "0x10004000", "name": "sub_10004000"},
            ],
            0x400000,
            0x10000000,
        )
        self.assertEqual(len(pairs), 1)
        self.assertEqual(pairs[0]["ghidra_addr"], "0x401000")
        self.assertEqual(pairs[0]["ghidra"]["address"], "ram:00401000")
        self.assertEqual(pairs[0]["rva"], 0x1000)

        # 2. Codex R17 Finding 2: disable redirects and bypass proxies on IDA JSON-RPC POST
        c_post = ida_helper.Client(url="http://127.0.0.1:13337/mcp")
        with mock.patch.object(
            ida_helper.requests,
            "post",
            return_value=mock.MagicMock(status_code=307, headers={"Location": "http://127.0.0.1:9999/mcp"}),
        ) as m_post:
            with self.assertRaises(ida_helper.IDAError):
                c_post._post({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            self.assertFalse(m_post.call_args.kwargs.get("allow_redirects", True))
            self.assertEqual(m_post.call_args.kwargs.get("proxies"), {"http": None, "https": None, "all": None})

        with mock.patch.object(
            bridge.requests,
            "post",
            return_value=mock.MagicMock(status_code=302, headers={"Location": "http://127.0.0.1:9999/mcp"}),
        ) as m_bpost:
            with self.assertRaises(bridge._IdaFailure):
                bridge._ida_post("http://127.0.0.1:13337/mcp", "tools/list", {})
            self.assertFalse(m_bpost.call_args.kwargs.get("allow_redirects", True))
            self.assertEqual(m_bpost.call_args.kwargs.get("proxies"), {"http": None, "https": None, "all": None})

        # 3. Codex R17 Finding 3: paginate >1000 functions in sync_annotations, ida_sync, collect_ghidra, collect_ida
        g_pages = [
            [{"address": f"0x{0x401000 + i * 0x10:x}", "name": f"g_{i}"} for i in range(1000)],
            [{"address": f"0x{0x401000 + i * 0x10:x}", "name": f"g_{i}"} for i in range(1000, 1200)],
        ]
        i_pages = [
            [{"addr": f"0x{0x10001000 + i * 0x10:x}", "name": f"sub_{1000 + i}"} for i in range(1000)],
            [{"addr": f"0x{0x10001000 + i * 0x10:x}", "name": f"sub_{1000 + i}"} for i in range(1000, 1200)],
        ]

        class _PagedGhidra:
            def __init__(self):
                self.calls = []

            def get(self, ep, params=None):
                self.calls.append((ep, dict(params or {})))
                if ep == "program":
                    return {"result": {"executablePath": "/opt/bin/app", "executableMD5": "aa" * 16, "imageBase": "400000"}}
                if ep == "functions":
                    off = int((params or {}).get("offset", 0))
                    page = g_pages[0] if off == 0 else g_pages[1] if off == 1000 else []
                    lim = int((params or {}).get("limit", 1000))
                    return {"result": page[:lim], "meta": {"total": 1200}}
                return {"result": []}

        class _PagedIdaClient:
            endpoint = "http://127.0.0.1:13337/mcp"

            def __init__(self):
                self.fn_calls = []

            def health(self, require_idle=False):
                return {"status": "ok", "hexrays_ready": True}

            def metadata(self):
                return {"path": "/opt/bin/app", "md5": "aa" * 16, "base": "0x10000000"}

            def functions(self, offset=0, count=100, fetch_full=False):
                self.fn_calls.append((offset, count))
                if offset == 0:
                    return {"data": {"data": i_pages[0], "total": 1200, "cursor": {"next": 1000, "done": False}}}
                return {"data": {"data": i_pages[1], "total": 1200, "cursor": {"done": True}}}

        sync_out = ida_helper.sync_annotations(
            _PagedGhidra(), _PagedIdaClient(),
            direction="ghidra-to-ida", apply=False,
            include_comments=False, include_signatures=False,
            max_functions=1200,
        )
        self.assertEqual(sync_out["summary"]["matched_functions"], 1200)
        self.assertEqual(sync_out["summary"]["renames"], 1200)

        pg_report = _PagedGhidra()
        rep_g = report_mod.collect_ghidra(pg_report, report_mod.ReportRequest(binary="/opt/bin/app", max_functions=1200))
        self.assertEqual(len(rep_g["functions"]), 1200)
        self.assertEqual(rep_g["function_total"], 1200)

        with mock.patch.object(ida_helper, "resolve_client", return_value=(_PagedIdaClient(), {"enabled": True})):
            rep_i = report_mod.collect_ida(rep_g, report_mod.ReportRequest(binary="/opt/bin/app", max_functions=1200))
        self.assertEqual(len(rep_i["functions"]), 1200)
        self.assertFalse(rep_i["functions_truncated"])

        with mock.patch.object(bridge, "_ida_settings", return_value={"enabled": True, "allow_remote": False, "allow_unsafe": False, "host": "127.0.0.1", "port": 0, "url": ""}), \
                mock.patch.object(bridge, "_ida_select_endpoint", return_value=("http://127.0.0.1:13337/mcp", {"allow_remote": False, "allow_unsafe": False})), \
                mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                mock.patch.object(bridge, "_ida_read_metadata", return_value={"path": "/opt/bin/app", "md5": "aa" * 16, "base": "0x10000000"}), \
                mock.patch.object(bridge, "safe_get", side_effect=lambda port, ep, params=None: _PagedGhidra().get(ep, params)), \
                mock.patch.object(bridge, "_ida_call_tool", side_effect=[
                    {"data": {"status": "ok", "hexrays_ready": True}},
                    {"data": {"data": i_pages[0], "total": 1200, "cursor": {"next": 1000, "done": False}}},
                    {"data": {"data": i_pages[1], "total": 1200, "cursor": {"done": True}}},
                ]):
            b_sync = bridge.ida_sync.__wrapped__(
                port=8192, direction="ghidra-to-ida", apply=False,
                include_comments=False, include_signatures=False, max_functions=1200,
            )
            self.assertTrue(b_sync["success"])
            self.assertEqual(b_sync["result"]["summary"]["matched_functions"], 1200)

        # 4. SSRF userinfo backslash, empty loopback host, readOnlyHint bypass, JSON-RPC id mismatch
        for bad_ssrf in (
            "http://169.254.169.254\\@127.0.0.1:13337/mcp",
            "http://user:pass@127.0.0.1:13337/mcp",
        ):
            with self.assertRaises(ida_helper.IDAError):
                ida_helper.validate_endpoint_url(bad_ssrf)
            with self.assertRaises(bridge._IdaFailure):
                bridge._ida_validate_url(bad_ssrf)
        self.assertFalse(ida_helper.is_loopback_host(""))
        self.assertFalse(bridge._ida_is_loopback(""))

        ro_client = ida_helper.Client(url="http://127.0.0.1:13337/mcp", allow_unsafe=False)
        ro_client._read_only["set_comments"] = True
        ro_client._read_only["py_eval"] = True
        self.assertFalse(ro_client._is_read_only("set_comments"))
        self.assertFalse(ro_client._is_read_only("py_eval"))
        with self.assertRaises(ida_helper.IDAError) as ro_exc:
            ro_client.call_tool("py_eval", {})
        self.assertEqual(ro_exc.exception.code, "IDA_UNSAFE_REFUSED")

        with mock.patch.object(
            ida_helper.requests,
            "post",
            return_value=mock.MagicMock(status_code=200, text=json.dumps({"jsonrpc": "2.0", "id": 999, "result": {}}), json=lambda: {"jsonrpc": "2.0", "id": 999, "result": {}}),
        ):
            with self.assertRaises(ida_helper.IDAError):
                ro_client._post("tools/list", {})

        # 5. verify_binary_identity rejects name-only fallback & all-zero MD5
        v_name = core_ida_sync.verify_binary_identity({"name": "app"}, {"module": "app"})
        self.assertFalse(v_name["ok"])
        self.assertEqual(v_name["code"], "IDA_NOT_SAME_BINARY")
        v_zero = core_ida_sync.verify_binary_identity({"executableMD5": "0" * 32}, {"md5": "0" * 32})
        self.assertFalse(v_zero["ok"])
        self.assertEqual(v_zero["code"], "IDA_NOT_SAME_BINARY")
        with self.assertRaises(ida_helper.IDAError):
            ida_helper.correlate_target({"name": "app"}, {"module": "app"})

        # 6. TargetDescriptor, doctor, mcpconfig, report.collect_ida_code, CLI, TableFormatter
        td = TargetDescriptor.from_program_and_ida(
            {"executablePath": "/opt/bin/app", "executableMD5": "aa" * 16, "executableSHA256": "ab" * 32, "imageBase": "400000"},
            {"path": "/opt/bin/app", "md5": "aa" * 16, "sha256": "ab" * 32, "base": "0x10000000", "size": "1024"},
        )
        self.assertEqual(td.module_size, 1024)
        self.assertEqual(td.identity()["match"], "sha256")
        self.assertIsNone(_ghidra_int("-0x10"))
        self.assertEqual(_ghidra_space("overlay::00401000"), "overlay::")

        mock_g = mock.MagicMock()
        mock_g.get.return_value = {"result": {"address": "ram:00401000", "name": "f"}}
        _function(mock_g, "ram:00401000")
        self.assertEqual(mock_g.get.call_args[0][0], "functions/ram%3A00401000")

        cfg_bool_port = type("Cfg", (), {"ida_section": lambda self: {"enabled": True, "port": True}})()
        self.assertEqual(doctor_mod.check_ida(cfg_bool_port).status, doctor_mod.STATUS_FAIL)
        cfg_bad_host = type("Cfg", (), {"ida_section": lambda self: {"enabled": True, "host": "evil.example"}})()
        self.assertEqual(doctor_mod.check_ida(cfg_bad_host).status, doctor_mod.STATUS_FAIL)

        masked_doc = mcpconfig_mod.mask({"mcpServers": {"ida": {"type": "http", "url": "http://u:secret@127.0.0.1:13337/mcp"}}})
        self.assertNotIn("secret", masked_doc["mcpServers"]["ida"]["url"])
        self.assertNotIn("secret", "\n".join(mcpconfig_mod.summary({"mcpServers": {"ida": {"type": "http", "url": "http://u:secret@127.0.0.1:13337/mcp"}}})))
        self.assertIsNone(mcpconfig_mod.ida_entry({"enabled": True, "port": True})[0])

        mock_code_client = mock.MagicMock()
        mock_code_client.decompile.return_value = {"data": {"code": "int f(void) { return 0; }", "cursor": {"done": True}}}
        code_items = report_mod.collect_ida_code(
            {"enabled": True, "_client": mock_code_client, "correlation": {"ghidra_image_base": "0x400000", "ida_image_base": "0x10000000"}},
            [{"address": "ram:00401000", "name": "f"}, {"address": "overlay::00402000", "name": "ov"}],
            limit=5,
        )
        self.assertEqual(len(code_items), 1)
        self.assertEqual(code_items[0]["address"], "401000")

        cli_runner = CliRunner()
        dry = cli_runner.invoke(cli_main, ["--json", "--dry-run", "ida", "call", "   "])
        self.assertNotEqual(dry.exit_code, 0)

        tfmt = TableFormatter(use_colors=False)
        out_idx = tfmt.format_ida({"kind": "export_read", "data": {"artifact": "index", "records": ["bad", {"addr": "0x1", "name": "f"}], "truncated": True}})
        self.assertIn("export truncated", out_idx)
        out_disasm = tfmt.format_ida({"kind": "disasm", "data": {"addr": "0x1", "asm": {"lines": ["0x1: nop"], "cursor": {"done": False}}}})
        self.assertIn("partial", out_disasm)
        self.assertFalse(ida_helper._pid_alive(99999999))

    def test_round18_unowned_export_files_all_proxy_and_port_precedence(self):
        import requests as requests_mod

        from ghydra import doctor as doctor_mod
        from ghydra import mcpconfig as mcpconfig_mod
        from ghydra.core import ida_sync as core_ida_sync

        # 1. Codex R18 Finding 1: an unowned working directory is never swept.
        state_a = _FakeIDAState(module="a.exe", md5="11" * 16)
        state_a.functions_list = [{"addr": "0x140001000", "name": "manual_analysis", "size": "0x10"}]
        with tempfile.TemporaryDirectory() as tmp, _ServerFixture(state_a) as srv_a:
            client_a = ida_helper.Client(port=srv_a.port)
            work = Path(tmp, "work")
            work.mkdir()
            (work / "manual_analysis.c").write_text("/* user C source */\n", encoding="utf-8")
            (work / "manual_patch.asm").write_text("; user ASM source\n", encoding="utf-8")

            with self.assertRaises(ida_helper.IDAError) as refused:
                ida_helper.export_database(client_a, output=str(work), include_disasm=False)
            self.assertEqual("IDA_ERROR", refused.exception.code)
            self.assertIn("unowned", str(refused.exception))
            self.assertEqual("/* user C source */\n", (work / "manual_analysis.c").read_text(encoding="utf-8"))
            self.assertEqual("; user ASM source\n", (work / "manual_patch.asm").read_text(encoding="utf-8"))

            forced = ida_helper.export_database(client_a, output=str(work), include_disasm=False, force=True)
            self.assertFalse(forced["reused"])
            self.assertEqual("/* user C source */\n", (work / "manual_analysis.c").read_text(encoding="utf-8"))
            self.assertEqual("; user ASM source\n", (work / "manual_patch.asm").read_text(encoding="utf-8"))
            recs = ida_helper.index_records(work)
            self.assertEqual(1, len(recs))
            self.assertNotEqual("manual_analysis.c", recs[0]["file_c"])
            self.assertIn("return 0", ida_helper.read_export(str(work), "manual_analysis", artifact="c")["text"])

            # An owned directory: re-export replaces indexed artifacts but keeps user files.
            (work / "precious.c").write_text("/* keep me */\n", encoding="utf-8")
            ida_helper.export_database(client_a, output=str(work), include_disasm=False, force=True)
            self.assertEqual("/* keep me */\n", (work / "precious.c").read_text(encoding="utf-8"))

            # Failure-path cleanup removes only the current attempt's artifacts.
            state_b = _FakeIDAState(module="b.exe", md5="22" * 16)
            state_b.functions_list = [{"addr": "0x140001000", "name": "beta_fn", "size": "0x10"}]
            with _ServerFixture(state_b) as srv_b:
                client_b = ida_helper.Client(port=srv_b.port)

                def _no_batch(addrs, *, fmt="json", fetch_full=True):
                    raise ida_helper.IDAError("no batch", code="IDA_ERROR")

                with mock.patch.object(client_b, "export_funcs", side_effect=_no_batch), \
                        mock.patch.object(client_b, "decompile", return_value={"data": {"code": "int beta_fn(void) { return 2; }"}}), \
                        mock.patch.object(ida_helper, "_fetch_full_disasm_lines", side_effect=OSError("disk fail")):
                    with self.assertRaises(OSError):
                        ida_helper.export_database(client_b, output=str(work), include_disasm=True, force=True)
            self.assertIsNone(ida_helper.export_state(str(work)))
            self.assertFalse((work / "beta_fn.c").exists())
            self.assertEqual("/* keep me */\n", (work / "precious.c").read_text(encoding="utf-8"))
            self.assertEqual("/* user C source */\n", (work / "manual_analysis.c").read_text(encoding="utf-8"))

            # A directory with only unrelated non-source files needs no force.
            notes = Path(tmp, "notes")
            notes.mkdir()
            (notes / "notes.txt").write_text("hello", encoding="utf-8")
            ok = ida_helper.export_database(client_a, output=str(notes), include_disasm=False)
            self.assertFalse(ok["reused"])
            self.assertEqual("hello", (notes / "notes.txt").read_text(encoding="utf-8"))

        # 2. idalib worker attempt manifest: success removes it, failure cleans only its files.
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = os.path.join(tmp, "sample.exe")
            Path(fake_bin).write_bytes(b"MZ")

            def _ok_worker(cmd, kwargs):
                dest = Path(cmd[4])
                (dest / "sub_1000.c").write_text("int sub_1000(void) { return 1; }\n", encoding="utf-8")
                (dest / "sub_1000.asm").write_text("0x1000: ret\n", encoding="utf-8")
                (dest / ".ghydra_attempt").write_text("sub_1000.c\nsub_1000.asm\n", encoding="utf-8")
                (dest / "index.jsonl").write_text(
                    json.dumps({"addr": "0x1000", "name": "sub_1000", "slug": "sub_1000", "file_c": "sub_1000.c", "file_asm": "sub_1000.asm"}) + "\n",
                    encoding="utf-8",
                )

            out_ok = os.path.join(tmp, "ok")
            with mock.patch("subprocess.Popen", _make_fake_popen(callback=_ok_worker)):
                exp = ida_helper.export_database(backend="idalib", idb_path=fake_bin, output=out_ok)
            self.assertEqual(1, exp["functions"])
            self.assertFalse(os.path.exists(os.path.join(out_ok, ".ghydra_attempt")))

            def _crashed_worker(cmd, kwargs):
                dest = Path(cmd[4])
                (dest / "partial_fn.c").write_text("partial\n", encoding="utf-8")
                (dest / ".ghydra_attempt").write_text("partial_fn.c\n", encoding="utf-8")

            out_bad = os.path.join(tmp, "bad")
            with mock.patch("subprocess.Popen", _make_fake_popen(returncode=1, stderr="boom", callback=_crashed_worker)):
                with self.assertRaises(ida_helper.IDAError):
                    ida_helper.export_database(backend="idalib", idb_path=fake_bin, output=out_bad)
            self.assertFalse(os.path.exists(os.path.join(out_bad, "partial_fn.c")))
            self.assertFalse(os.path.exists(os.path.join(out_bad, ".ghydra_attempt")))

        self.assertIn(".ghydra_attempt", ida_helper._IDALIB_EXPORT_SCRIPT)
        self.assertIn("os.listdir(out_dir)", ida_helper._IDALIB_EXPORT_SCRIPT)
        self.assertEqual(ida_helper._IDALIB_EXPORT_SCRIPT, bridge._CORE_IDALIB_EXPORT_SCRIPT)
        self.assertEqual({"foo"}, core_ida_sync.existing_export_stems(["foo.c", "FOO.ASM", "bar.txt"]))
        self.assertEqual({"foo"}, bridge._core_ida_existing_export_stems(["foo.c", "FOO.ASM", "bar.txt"]))

        # 3. Bridge mirror: guard, ownership-restricted invalidation, attempt cleanup.
        with tempfile.TemporaryDirectory() as tmp:
            b_work = os.path.join(tmp, "bwork")
            os.makedirs(b_work)
            with open(os.path.join(b_work, "user.c"), "w", encoding="utf-8") as fh:
                fh.write("/* user */\n")
            with self.assertRaises(bridge._IdaFailure):
                bridge._ida_guard_unowned_export_dir(b_work)
            bridge._ida_guard_unowned_export_dir(b_work, force=True)
            with open(os.path.join(b_work, "README.md"), "w", encoding="utf-8") as fh:
                fh.write("user readme\n")
            bridge._ida_invalidate_export_bundle(b_work)
            self.assertTrue(os.path.isfile(os.path.join(b_work, "user.c")))
            self.assertTrue(os.path.isfile(os.path.join(b_work, "README.md")))

            b_owned = os.path.join(tmp, "bowned")
            os.makedirs(b_owned)
            with open(os.path.join(b_owned, "owned.c"), "w", encoding="utf-8") as fh:
                fh.write("old export\n")
            with open(os.path.join(b_owned, "precious.c"), "w", encoding="utf-8") as fh:
                fh.write("/* keep */\n")
            with open(os.path.join(b_owned, "index.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"addr": "0x1", "name": "owned", "slug": "owned", "file_c": "owned.c", "file_asm": None}) + "\n")
            with open(os.path.join(b_owned, ".ghydra.json"), "w", encoding="utf-8") as fh:
                fh.write("{}")
            with open(os.path.join(b_owned, "README.md"), "w", encoding="utf-8") as fh:
                fh.write("export readme\n")
            bridge._ida_invalidate_export_bundle(b_owned)
            self.assertFalse(os.path.exists(os.path.join(b_owned, "owned.c")))
            self.assertFalse(os.path.exists(os.path.join(b_owned, "index.jsonl")))
            self.assertFalse(os.path.exists(os.path.join(b_owned, "README.md")))
            self.assertEqual("/* keep */\n", Path(b_owned, "precious.c").read_text(encoding="utf-8"))

            b_run = os.path.join(tmp, "brun")
            os.makedirs(b_run)
            with open(os.path.join(b_run, "precious.c"), "w", encoding="utf-8") as fh:
                fh.write("/* keep */\n")
            with _ServerFixture(state_a) as srv_a:
                cnt, _ = bridge._ida_run_mcp_export(
                    f"http://127.0.0.1:{srv_a.port}/mcp",
                    {"allow_remote": False, "allow_unsafe": False},
                    b_run, state_a.input_path, state_a.md5, [], 10, False,
                )
                self.assertEqual(1, cnt)
            self.assertEqual("/* keep */\n", Path(b_run, "precious.c").read_text(encoding="utf-8"))
            state_b2 = _FakeIDAState(module="b.exe", md5="22" * 16)
            state_b2.functions_list = [{"addr": "0x140001000", "name": "beta_fn", "size": "0x10"}]
            with mock.patch.object(bridge, "_ida_collect_mcp_export_functions", side_effect=lambda *a: (state_b2.functions_list, 1, True)), \
                    mock.patch.object(bridge, "_ida_call_tool", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    bridge._ida_run_mcp_export(
                        "http://127.0.0.1:1/mcp",
                        {"allow_remote": False, "allow_unsafe": False},
                        b_run, state_b2.input_path, state_b2.md5, [], 10, False,
                    )
            self.assertIsNone(bridge._ida_export_state(b_run))
            self.assertFalse(os.path.exists(os.path.join(b_run, "beta_fn.c")))
            self.assertEqual("/* keep */\n", Path(b_run, "precious.c").read_text(encoding="utf-8"))

        # 4. Codex R18 Finding 2: ALL_PROXY / all_proxy must not carry loopback RPC bodies.
        with mock.patch.object(requests_mod.utils, "getproxies", return_value={"all": "http://127.0.0.1:9"}):
            sess = requests_mod.Session()
            leaky = sess.merge_environment_settings(
                "http://127.0.0.1:13337/mcp", {"http": None, "https": None}, None, None, None)
            self.assertTrue(leaky["proxies"])
            sealed = sess.merge_environment_settings(
                "http://127.0.0.1:13337/mcp", {"http": None, "https": None, "all": None}, None, None, None)
            self.assertFalse(sealed["proxies"])

        c_dl = ida_helper.Client(url="http://127.0.0.1:13337/mcp")
        with mock.patch.object(
            ida_helper.requests, "get",
            return_value=mock.MagicMock(status_code=200, json=lambda: {"data": ["full"]}),
        ) as m_get:
            c_dl.download_output("/output/abc.json")
            self.assertEqual(m_get.call_args.kwargs.get("proxies"), {"http": None, "https": None, "all": None})

        truncated_reply = {
            "content": [{"type": "text", "text": json.dumps({"data": ["partial"]})}],
            "structuredContent": {"data": ["partial"]},
            "_meta": {"ida_mcp": {"output_truncated": True, "download_url": "/output/abc.json"}},
        }

        def _fake_post(endpoint, method, params=None, **kwargs):
            if method == "tools/list":
                return {"tools": []}
            return truncated_reply

        with mock.patch.object(bridge, "_ida_post", side_effect=_fake_post), \
                mock.patch.object(
                    bridge.requests, "get",
                    return_value=mock.MagicMock(status_code=200, json=lambda: {"data": ["full"]}),
                ) as m_bget:
            out = bridge._ida_call_tool("http://127.0.0.1:13337/mcp", "list_funcs", {}, fetch_full=True)
            self.assertEqual({"data": ["full"]}, out["data"])
            self.assertEqual(m_bget.call_args.kwargs.get("proxies"), {"http": None, "https": None, "all": None})

        # 5. Codex R18 Finding 3: configured port wins over GHYDRA_IDA_PORT in entry & doctor.
        with mock.patch.dict(os.environ, {"GHYDRA_IDA_PORT": "14444"}, clear=False):
            self.assertEqual(13338, ida_helper.resolve_config({"port": 13338})["port"])
            entry, reason = mcpconfig_mod.ida_entry({"enabled": True, "port": 13338})
            self.assertIsNone(reason)
            self.assertEqual("http://127.0.0.1:13338/mcp", entry["url"])

            cfg = type("Cfg", (), {"ida_section": lambda self: {"enabled": True, "port": 13338}})()
            with mock.patch.object(ida_helper, "Client") as m_client:
                m_client.return_value.health.return_value = {"module": "sample.exe"}
                m_client.return_value.endpoint = "http://127.0.0.1:13338/mcp"
                chk = doctor_mod.check_ida(cfg)
                self.assertEqual(doctor_mod.STATUS_OK, chk.status)
                self.assertEqual(13338, m_client.call_args.kwargs.get("port"))

            env_only, _ = mcpconfig_mod.ida_entry({"enabled": True})
            self.assertEqual("http://127.0.0.1:14444/mcp", env_only["url"])
            # An invalid config port does not win resolution; the valid env port does.
            self.assertEqual(14444, ida_helper.resolve_config({"port": "abc"})["port"])
            env_wins, _ = mcpconfig_mod.ida_entry({"enabled": True, "port": "abc"})
            self.assertEqual("http://127.0.0.1:14444/mcp", env_wins["url"])

        with mock.patch.dict(os.environ, {"GHYDRA_IDA_PORT": "abc"}, clear=False):
            wins, _ = mcpconfig_mod.ida_entry({"enabled": True, "port": 13338})
            self.assertEqual("http://127.0.0.1:13338/mcp", wins["url"])
            cfg_bad = type("Cfg", (), {"ida_section": lambda self: {"enabled": True}})()
            self.assertEqual(doctor_mod.STATUS_FAIL, doctor_mod.check_ida(cfg_bad).status)

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GHYDRA_IDA_PORT", None)
            no_port, _ = mcpconfig_mod.ida_entry({"enabled": True})
            self.assertEqual("http://127.0.0.1:13337/mcp", no_port["url"])
            bad_cfg, bad_cfg_reason = mcpconfig_mod.ida_entry({"enabled": True, "port": "abc"})
            self.assertIsNone(bad_cfg)
            self.assertIn("invalid ida port", bad_cfg_reason.lower())

    def test_round19_unowned_readme_preservation_and_raw_bool_port(self):
        from ghydra import doctor as doctor_mod
        from ghydra import mcpconfig as mcpconfig_mod
        from ghydra.config.defaults import GhidraConfig

        # 1. Codex R19 Finding 1: an unowned user README.md is never replaced.
        state_a = _FakeIDAState(module="a.exe", md5="11" * 16)
        state_a.functions_list = [{"addr": "0x140001000", "name": "main", "size": "0x10"}]
        with tempfile.TemporaryDirectory() as tmp, _ServerFixture(state_a) as srv_a:
            client_a = ida_helper.Client(port=srv_a.port)
            work = Path(tmp, "readme-dir")
            work.mkdir()
            (work / "README.md").write_text("# My project\n", encoding="utf-8")

            with self.assertRaises(ida_helper.IDAError) as refused:
                ida_helper.export_database(client_a, output=str(work), include_disasm=False)
            self.assertEqual("IDA_ERROR", refused.exception.code)
            self.assertEqual("# My project\n", (work / "README.md").read_text(encoding="utf-8"))

            forced = ida_helper.export_database(client_a, output=str(work), include_disasm=False, force=True)
            self.assertFalse(forced["reused"])
            self.assertEqual("# My project\n", (work / "README.md.user").read_text(encoding="utf-8"))
            self.assertIn("IDA Export", (work / "README.md").read_text(encoding="utf-8"))
            self.assertIn("IDA Export", ida_helper.read_export(str(work), artifact="readme")["text"])

            # A second forced export keeps the preserved user document.
            ida_helper.export_database(client_a, output=str(work), include_disasm=False, force=True)
            self.assertEqual("# My project\n", (work / "README.md.user").read_text(encoding="utf-8"))

            # The idalib backend preserves it too.
            fake_bin = os.path.join(tmp, "sample.exe")
            Path(fake_bin).write_bytes(b"MZ")
            idalib_dir = Path(tmp, "idalib-readme")
            idalib_dir.mkdir()
            (idalib_dir / "README.md").write_text("# idalib user doc\n", encoding="utf-8")

            def _ok_worker(cmd, kwargs):
                dest = Path(cmd[4])
                (dest / "sub_1000.c").write_text("int sub_1000(void) { return 1; }\n", encoding="utf-8")
                (dest / "index.jsonl").write_text(
                    json.dumps({"addr": "0x1000", "name": "sub_1000", "slug": "sub_1000", "file_c": "sub_1000.c", "file_asm": None}) + "\n",
                    encoding="utf-8",
                )

            with mock.patch("subprocess.Popen", _make_fake_popen(callback=_ok_worker)):
                exp = ida_helper.export_database(
                    backend="idalib", idb_path=fake_bin, output=str(idalib_dir),
                    include_disasm=False, force=True,
                )
            self.assertEqual(1, exp["functions"])
            self.assertEqual("# idalib user doc\n", (idalib_dir / "README.md.user").read_text(encoding="utf-8"))
            self.assertIn("IDA Export", (idalib_dir / "README.md").read_text(encoding="utf-8"))

        # Bridge mirror: the guard refuses, the runner preserves.
        with tempfile.TemporaryDirectory() as tmp, _ServerFixture(state_a) as srv_a:
            b_dir = os.path.join(tmp, "bridge-readme")
            os.makedirs(b_dir)
            with open(os.path.join(b_dir, "README.md"), "w", encoding="utf-8") as fh:
                fh.write("# bridge user doc\n")
            with self.assertRaises(bridge._IdaFailure):
                bridge._ida_guard_unowned_export_dir(b_dir)
            bridge._ida_guard_unowned_export_dir(b_dir, force=True)
            cnt, _ = bridge._ida_run_mcp_export(
                f"http://127.0.0.1:{srv_a.port}/mcp",
                {"allow_remote": False, "allow_unsafe": False},
                b_dir, state_a.input_path, state_a.md5, [], 10, False,
            )
            self.assertEqual(1, cnt)
            self.assertEqual("# bridge user doc\n", Path(b_dir, "README.md.user").read_text(encoding="utf-8"))
            self.assertIn("IDA Export", Path(b_dir, "README.md").read_text(encoding="utf-8"))

        # 2. Codex R19 Finding 2: config loading keeps a boolean port raw.
        cfg_bool = GhidraConfig.from_dict({"ida": {"enabled": True, "port": True}})
        self.assertIs(True, cfg_bool.ida_section()["port"])
        self.assertIs(True, cfg_bool.to_dict()["ida"]["port"])
        with mock.patch.dict(os.environ, {"GHYDRA_IDA_PORT": "14444"}, clear=False):
            entry, reason = mcpconfig_mod.ida_entry(cfg_bool.ida_section())
            self.assertIsNone(reason)
            self.assertEqual("http://127.0.0.1:14444/mcp", entry["url"])
            raw_entry, _ = mcpconfig_mod.ida_entry({"enabled": True, "port": True})
            self.assertEqual(entry["url"], raw_entry["url"])
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GHYDRA_IDA_PORT", None)
            bad_entry, bad_reason = mcpconfig_mod.ida_entry(cfg_bool.ida_section())
            self.assertIsNone(bad_entry)
            self.assertIn("invalid ida port", bad_reason.lower())
            self.assertEqual(doctor_mod.STATUS_FAIL, doctor_mod.check_ida(cfg_bool).status)

        cfg_bad_str = GhidraConfig.from_dict({"ida": {"enabled": True, "port": "abc"}})
        self.assertEqual("abc", cfg_bad_str.ida_section()["port"])
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GHYDRA_IDA_PORT", None)
            bad_str_entry, bad_str_reason = mcpconfig_mod.ida_entry(cfg_bad_str.ida_section())
            self.assertIsNone(bad_str_entry)
            self.assertIn("invalid ida port", bad_str_reason.lower())

    def test_round20_raw_port_discovery_guard_and_dry_run_precedence(self):
        from ghydra.config.config_manager import ConfigManager
        from ghydra.config.defaults import GhidraConfig

        os.environ.pop("GHYDRA_IDA_PORT", None)
        os.environ.pop("GHYDRA_IDA_URL", None)

        # 1. Codex R20 Finding 1: an invalid raw configured port refuses discovery.
        fake_instances = [{"host": "127.0.0.1", "port": 17777, "endpoint": "http://127.0.0.1:17777/mcp", "reachable": True}]
        for bad_section in (
            {"enabled": True, "port": True},
            {"enabled": True, "port": "abc"},
            {"enabled": True, "port": 70000},
        ):
            with mock.patch.object(ida_helper, "discover_instances", return_value=fake_instances) as m_disc:
                with self.assertRaises(ida_helper.IDAError) as exc:
                    ida_helper.resolve_client(bad_section)
                self.assertEqual("IDA_ERROR", exc.exception.code)
                m_disc.assert_not_called()
        cfg_loaded = GhidraConfig.from_dict({"ida": {"enabled": True, "port": True}})
        with mock.patch.object(ida_helper, "discover_instances", return_value=fake_instances) as m_disc:
            with self.assertRaises(ida_helper.IDAError):
                ida_helper.resolve_client(cfg_loaded.ida_section())
            m_disc.assert_not_called()
        # No configured port: discovery still works.
        with mock.patch.object(ida_helper, "discover_instances", return_value=fake_instances), \
                mock.patch.object(ida_helper, "select_instance", return_value=fake_instances[0]):
            client, _ = ida_helper.resolve_client({"enabled": True})
            self.assertEqual(17777, client.port)
        # A valid env port still wins over an invalid config port.
        with mock.patch.dict(os.environ, {"GHYDRA_IDA_PORT": "14444"}, clear=False):
            client, _ = ida_helper.resolve_client({"enabled": True, "port": True})
            self.assertEqual(14444, client.port)

        # Bridge mirror: _ida_select_endpoint validates the raw port before discovery.
        with mock.patch.object(bridge, "_ida_settings", return_value={"enabled": True, "allow_remote": False, "allow_unsafe": False, "host": "127.0.0.1", "port": 0, "url": ""}), \
                mock.patch.object(bridge, "_ida_config_raw_section", return_value={"port": True}), \
                mock.patch.object(bridge, "_ida_discover_instances", return_value=[]) as m_bdisc:
            with self.assertRaises(bridge._IdaFailure) as b_exc:
                bridge._ida_select_endpoint()
            self.assertEqual("IDA_ERROR", b_exc.exception.code)
            m_bdisc.assert_not_called()

        # 2. Codex R20 Finding 2: the dry-run preview uses execution's precedence.
        runner = CliRunner()
        cfg = GhidraConfig.from_dict({"ida": {"enabled": True, "url": "http://127.0.0.1:13337/mcp", "port": 13337}})
        with mock.patch.object(ConfigManager, "load", return_value=cfg):
            r = runner.invoke(cli, ["--json", "--dry-run", "ida", "call", "rename_funcs", "--arg", "name=foo", "--ida-port", "14444"])
            self.assertEqual(0, r.exit_code, r.output)
            self.assertEqual("http://127.0.0.1:14444/mcp", json.loads(r.output)["data"]["endpoint"])
            r2 = runner.invoke(cli, ["--json", "--dry-run", "ida", "call", "rename_funcs", "--arg", "name=foo"])
            self.assertEqual(0, r2.exit_code, r2.output)
            self.assertEqual("http://127.0.0.1:13337/mcp", json.loads(r2.output)["data"]["endpoint"])
            r3 = runner.invoke(cli, ["--json", "--dry-run", "ida", "call", "rename_funcs", "--arg", "name=foo", "--ida-host", "127.0.0.1"])
            self.assertEqual(0, r3.exit_code, r3.output)
            self.assertEqual("http://127.0.0.1:13337/mcp", json.loads(r3.output)["data"]["endpoint"])
        cfg_bool = GhidraConfig.from_dict({"ida": {"enabled": True, "port": True}})
        with mock.patch.object(ConfigManager, "load", return_value=cfg_bool):
            r4 = runner.invoke(cli, ["--json", "--dry-run", "ida", "call", "rename_funcs", "--arg", "name=foo", "--ida-port", "14444"])
            self.assertEqual(0, r4.exit_code, r4.output)
            self.assertEqual("http://127.0.0.1:14444/mcp", json.loads(r4.output)["data"]["endpoint"])
            r5 = runner.invoke(cli, ["--json", "--dry-run", "ida", "call", "rename_funcs", "--arg", "name=foo"])
            self.assertNotEqual(0, r5.exit_code)
            self.assertIn("IDA_ERROR", r5.output)

    def test_round21_configured_host_discovery_and_false_port_retention(self):
        from ghydra.config.defaults import GhidraConfig

        os.environ.pop("GHYDRA_IDA_PORT", None)
        os.environ.pop("GHYDRA_IDA_URL", None)
        os.environ.pop("GHYDRA_IDA_HOST", None)

        # 1. Codex R21 Finding 1: discovery honors the configured host.
        inst_a = {"host": "127.0.0.1", "port": 17777, "endpoint": "http://127.0.0.1:17777/mcp", "reachable": True}
        inst_b = {"host": "127.0.0.2", "port": 17777, "endpoint": "http://127.0.0.2:17777/mcp", "reachable": True}
        with mock.patch.object(ida_helper, "discover_instances", return_value=[inst_a]):
            with self.assertRaises(ida_helper.IDAError) as exc:
                ida_helper.resolve_client({"enabled": True, "host": "127.0.0.2"})
            self.assertEqual("IDA_MISSING", exc.exception.code)
        with mock.patch.object(ida_helper, "discover_instances", return_value=[inst_a, inst_b]), \
                mock.patch.object(ida_helper, "select_instance", side_effect=lambda insts, **kw: insts[0]):
            client, _ = ida_helper.resolve_client({"enabled": True, "host": "127.0.0.2"})
            self.assertEqual("127.0.0.2", client.host)
            self.assertEqual(17777, client.port)
        with mock.patch.dict(os.environ, {"GHYDRA_IDA_HOST": "127.0.0.2"}, clear=False), \
                mock.patch.object(ida_helper, "discover_instances", return_value=[inst_a]):
            with self.assertRaises(ida_helper.IDAError):
                ida_helper.resolve_client({"enabled": True})
        with mock.patch.object(ida_helper, "discover_instances", return_value=[inst_a]), \
                mock.patch.object(ida_helper, "select_instance", side_effect=lambda insts, **kw: insts[0]):
            client, _ = ida_helper.resolve_client({"enabled": True})
            self.assertEqual("127.0.0.1", client.host)

        # Bridge mirror: _ida_select_endpoint filters by the configured host.
        with mock.patch.object(bridge, "_ida_settings", return_value={"enabled": True, "allow_remote": False, "allow_unsafe": False, "host": "127.0.0.2", "port": 0, "url": ""}), \
                mock.patch.object(bridge, "_ida_config_raw_section", return_value={"host": "127.0.0.2"}), \
                mock.patch.object(bridge, "_ida_discover_instances", return_value=[inst_a]):
            with self.assertRaises(bridge._IdaFailure) as b_exc:
                bridge._ida_select_endpoint()
            self.assertEqual("IDA_MISSING", b_exc.exception.code)
        with mock.patch.object(bridge, "_ida_settings", return_value={"enabled": True, "allow_remote": False, "allow_unsafe": False, "host": "127.0.0.2", "port": 0, "url": ""}), \
                mock.patch.object(bridge, "_ida_config_raw_section", return_value={"host": "127.0.0.2"}), \
                mock.patch.object(bridge, "_ida_discover_instances", return_value=[inst_a, inst_b]):
            ep, _ = bridge._ida_select_endpoint()
            self.assertEqual("http://127.0.0.2:17777/mcp", ep)

        # 2. Codex R21 Finding 2: port False survives loading and section construction.
        cfg_false = GhidraConfig.from_dict({"ida": {"enabled": True, "port": False}})
        self.assertIs(False, cfg_false.ida_port)
        self.assertIs(False, cfg_false.ida_section()["port"])
        self.assertIs(False, cfg_false.to_dict()["ida"]["port"])
        with mock.patch.object(ida_helper, "discover_instances", return_value=[inst_a]) as m_disc:
            with self.assertRaises(ida_helper.IDAError) as f_exc:
                ida_helper.resolve_client(cfg_false.ida_section())
            self.assertEqual("IDA_ERROR", f_exc.exception.code)
            m_disc.assert_not_called()
        entry_f, reason_f = mcpconfig.ida_entry(cfg_false.ida_section())
        self.assertIsNone(entry_f)
        self.assertIn("invalid ida port", reason_f.lower())
        cfg_doc = type("Cfg", (), {"ida_section": lambda self: {"enabled": True, "port": False}})()
        self.assertEqual(doctor.STATUS_FAIL, doctor.check_ida(cfg_doc).status)

    def test_round22_plural_disasm_comments_preserved(self):
        from ghydra.formatters.table_formatter import TableFormatter

        # Codex R22: instruction entries may carry a plural ``comments`` array.
        payload = {
            "addr": "0x140001010",
            "asm": {
                "name": "pre_c_init",
                "lines": [
                    {"addr": "140001010", "instruction": "nop", "comments": ["ida existing", "analyst note"]},
                    {"addr": "140001014", "instruction": "mov eax, 1", "comment": "single", "comments": ["single", "extra"]},
                    {"addr": "140001018", "instruction": "ret"},
                ],
            },
        }
        expected = [
            "0x140001010: nop  ; ida existing; analyst note",
            "0x140001014: mov eax, 1  ; single; extra",
            "0x140001018: ret",
        ]
        self.assertEqual(expected, ida_helper.format_disasm_lines(payload))
        self.assertEqual(expected, bridge._ida_format_disasm_lines(payload))

        mcp_text = bridge.format_ida_result({"success": True, "result": payload})
        self.assertIn("0x140001010: nop  ; ida existing; analyst note", mcp_text)
        self.assertIn("0x140001014: mov eax, 1  ; single; extra", mcp_text)

        cli_text = TableFormatter(use_colors=False).format_ida({"kind": "disasm", "data": payload})
        self.assertIn("0x140001010: nop  ; ida existing; analyst note", cli_text)
        self.assertIn("0x140001014: mov eax, 1  ; single; extra", cli_text)

        # Non-list plural values are ignored rather than crashing the normalizer.
        odd = {"lines": [{"instruction": "nop", "comments": {"a": 1}}]}
        self.assertEqual(["nop"], ida_helper.format_disasm_lines(odd))
        self.assertEqual(["nop"], bridge._ida_format_disasm_lines(odd))

    def test_round23_export_reuse_scoped_to_idb_and_image_base(self):
        import time

        with tempfile.TemporaryDirectory() as tmp:
            # Same input binary and MD5, two IDBs rebased to different image bases.
            state_a = _FakeIDAState(module="same.exe", md5="33" * 16, base="0x140000000")
            state_a.idb_path = os.path.join(tmp, "a.i64")
            state_b = _FakeIDAState(module="same.exe", md5="33" * 16, base="0x180000000")
            state_b.idb_path = os.path.join(tmp, "b.i64")
            state_b.functions_list = [{"addr": "0x180001000", "name": "b_fn", "size": "0x20"}]
            out_dir = os.path.join(tmp, "shared")

            with _ServerFixture(state_a) as srv_a:
                client_a = ida_helper.Client(port=srv_a.port)
                first = ida_helper.export_database(client_a, output=out_dir)
                self.assertFalse(first["reused"])
                meta = json.loads(Path(out_dir, ".ghydra.json").read_text(encoding="utf-8"))
                self.assertEqual(state_a.idb_path, meta["idb_path"])
                self.assertEqual("0x140000000", meta["image_base"])
                self.assertTrue(ida_helper.export_database(client_a, output=out_dir)["reused"])

            with _ServerFixture(state_b) as srv_b:
                client_b = ida_helper.Client(port=srv_b.port)
                second = ida_helper.export_database(client_b, output=out_dir)
                self.assertFalse(second["reused"])
                meta = json.loads(Path(out_dir, ".ghydra.json").read_text(encoding="utf-8"))
                self.assertEqual(state_b.idb_path, meta["idb_path"])
                self.assertEqual("0x180000000", meta["image_base"])
                addrs = [str(r.get("addr")) for r in ida_helper.index_records(Path(out_dir))]
                self.assertIn("0x180001000", addrs)

            # The bridge fast path must refuse the other IDB's cached bundle too.
            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp, "GHYDRA_IDA": "1"}, clear=False):
                with _ServerFixture(state_a) as srv_a:
                    a1 = bridge.ida_export_start.__wrapped__(ida_port=srv_a.port, job_id="r23-a1")
                    self.assertTrue(a1["success"], a1)
                    st = a1
                    deadline = time.time() + 5.0
                    while st["result"]["status"] == "running" and time.time() < deadline:
                        time.sleep(0.05)
                        st = bridge.ida_export_status.__wrapped__(job_id="r23-a1")
                    self.assertEqual("done", st["result"]["status"])

                with _ServerFixture(state_b) as srv_b:
                    b1 = bridge.ida_export_start.__wrapped__(ida_port=srv_b.port, job_id="r23-b1")
                    self.assertTrue(b1["success"], b1)
                    self.assertFalse(b1["result"]["reused"], b1)
                    st = b1
                    deadline = time.time() + 5.0
                    while st["result"]["status"] == "running" and time.time() < deadline:
                        time.sleep(0.05)
                        st = bridge.ida_export_status.__wrapped__(job_id="r23-b1")
                    self.assertEqual("done", st["result"]["status"])
                    b_digest = b1["result"]["digest"]
                    self.assertNotEqual(a1["result"]["digest"], b_digest)
                    b_meta = json.loads(Path(tmp, "ida", b_digest, ".ghydra.json").read_text(encoding="utf-8"))
                    self.assertEqual(state_b.idb_path, b_meta["idb_path"])
                    self.assertEqual("0x180000000", b_meta["image_base"])

            # A legacy bundle with no recorded identity is refused, not reused.
            legacy = {"binary": "/bins/same.exe", "md5": "33" * 16, "complete": True}
            self.assertFalse(ida_helper.core_ida_sync.export_session_matches(
                legacy, idb_path=state_a.idb_path, image_base="0x140000000"
            ))
            self.assertFalse(bridge._core_ida_export_session_matches(
                legacy, idb_path=state_a.idb_path, image_base="0x140000000"
            ))

    def test_round24_post_merge_hardening(self):
        import time
        from ghydra.formatters.table_formatter import TableFormatter

        # 1. Custom non-ram image spaces (e.g. CODE:0000, rom:0000) and empty-space rejection
        sp_empty, ea_empty = ida_sync_core.parse_ea_with_space(":00401000")
        self.assertEqual("", sp_empty)
        self.assertEqual(0x401000, ea_empty)
        self.assertFalse(ida_sync_core.is_image_address_space(sp_empty))
        self.assertTrue(ida_sync_core.is_image_address_space("CODE", "CODE"))
        self.assertFalse(ida_sync_core.is_image_address_space("STACK", "CODE"))
        self.assertFalse(ida_sync_core.is_image_address_space("CODE", "ram"))

        gh_custom = {"executablePath": "/fw/rom.bin", "executableMD5": "ab" * 16, "imageBase": "CODE:0000"}
        ida_custom_meta = {"path": "/fw/rom.bin", "md5": "ab" * 16, "base": "CODE:0000"}
        ver_custom = ida_sync_core.verify_binary_identity(gh_custom, ida_custom_meta, {})
        self.assertTrue(ver_custom["ok"], ver_custom)
        self.assertEqual("CODE", ver_custom["ghidra_base_space"])
        corr_custom = ida_helper.correlate_target(gh_custom, ida_custom_meta, {})
        self.assertEqual("CODE:0", corr_custom["ghidra_image_base"])
        self.assertEqual("CODE:0", corr_custom["ida_image_base"])
        translated_g = ida_helper.ida_to_ghidra_address(
            "CODE:100", corr_custom["ida_image_base"], corr_custom["ghidra_image_base"],
            ida_base_space=corr_custom["ida_base_space"], ghidra_base_space=corr_custom["ghidra_base_space"],
        )
        self.assertEqual("CODE:100", translated_g)
        cmp_custom = report_module.compare_ghidra_ida(
            {"functions": [{"address": "CODE:0100", "name": "entry"}, {"address": "ram:0100", "name": "wrong"}]},
            {"enabled": True, "correlation": corr_custom, "functions": [{"addr": "CODE:100", "name": "entry"}]},
        )
        self.assertEqual(1, cmp_custom["both_count"])
        self.assertEqual([], cmp_custom["only_ghidra"])
        self.assertEqual([], cmp_custom["only_ida"])

        # 2. Zero/placeholder hashes and bare names rejected cleanly
        self.assertEqual("", ida_sync_core.is_valid_md5("0" * 32))
        self.assertEqual("", ida_sync_core.is_valid_md5("not-an-md5"))
        self.assertEqual("aa" * 16, ida_sync_core.is_valid_md5("AA" * 16))
        td_zero = TargetDescriptor.from_program_and_ida(
            {"executablePath": "sample.exe", "executableMD5": "0" * 32, "executableSHA256": "0" * 64, "imageBase": "0x1000"},
            {"path": "sample.exe", "md5": "0" * 32, "sha256": "0" * 64, "base": "0x1000"},
        )
        self.assertFalse(td_zero.same_binary())
        with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False):
            s1 = _FakeIDAState(module="a.exe", md5="0" * 32, base="0x140000000")
            s1.input_path = "/bins/a.exe"
            s2 = _FakeIDAState(module="b.exe", md5="0" * 32, base="0x140000000")
            s2.input_path = "/bins/b.exe"
            with _ServerFixture(s1) as srv1, _ServerFixture(s2) as srv2:
                ep1 = f"http://127.0.0.1:{srv1.port}/mcp"
                ep2 = f"http://127.0.0.1:{srv2.port}/mcp"
                with mock.patch.object(bridge, "_ida_discover_instances", return_value=[
                    {"host": "127.0.0.1", "port": srv1.port, "endpoint": ep1, "health": {"status": "ok"}, "metadata": {"md5": "0" * 32, "path": "/bins/a.exe"}},
                    {"host": "127.0.0.1", "port": srv2.port, "endpoint": ep2, "health": {"status": "ok"}, "metadata": {"md5": "0" * 32, "path": "/bins/b.exe"}},
                ]):
                    ep_sel, _ = bridge._ida_select_endpoint(md5="0" * 32, binary_path="/bins/b.exe")
                    self.assertEqual(ep2, ep_sel)

        # 3. Config precedence, port:0 / port:false / "0", and doctor checks
        with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1", "GHYDRA_IDA_PORT": "badport", "GHYDRA_IDA_URL": "http://127.0.0.1:13337/mcp"}, clear=False):
            raw0 = GhidraConfig.from_dict({"ida": {"enabled": True, "port": 0}}).ida_section()
            self.assertEqual("badport", ida_helper.raw_port_for_validation(raw0))
            self.assertEqual("badport", bridge._ida_raw_port_for_validation(raw0))
            raw_false = {"enabled": True, "port": False}
            self.assertEqual("", ida_helper.resolve_config(raw_false)["url"])
            with mock.patch.object(bridge, "_ida_config_raw_section", return_value=raw_false):
                self.assertEqual("", bridge._ida_settings()["url"])
            with self.assertRaises(ida_helper.IDAError):
                ida_helper.validate_raw_port("0")
            with self.assertRaises(bridge._IdaFailure):
                bridge._ida_validate_raw_port("0")
            with mock.patch.object(ida_helper.Client, "health", return_value={"status": "ok", "module": "ok.exe"}):
                cfg_url_win = type("Cfg", (), {"ida_section": lambda self: {"enabled": True, "url": "http://127.0.0.1:13337/mcp"}})()
                self.assertEqual(doctor.STATUS_OK, doctor.check_ida(cfg_url_win).status)

        with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1", "GHYDRA_IDA_HOST": "127.0.0.2"}, clear=False):
            cfg_host = type("Cfg", (), {"ida_section": lambda self: {"enabled": True, "host": "127.0.0.2"}})()
            with mock.patch.object(ida_helper, "discover_instances", return_value=[{"host": "127.0.0.1", "port": 13337, "reachable": True}]), \
                 mock.patch.object(ida_helper, "check_idalib_available", return_value={"available": False}):
                self.assertEqual(doctor.STATUS_WARN, doctor.check_ida(cfg_host).status)

        # 4. RPC boolean id, readOnlyHint strict bool, overflow control chars, and {"result": {...}} unwrap
        with mock.patch.dict(os.environ, {"GHYDRA_IDA": "1"}, clear=False):
            class _Resp:
                status_code = 200
                text = "{}"

                def __init__(self, payload):
                    self._p = payload

                def json(self):
                    return self._p

            with mock.patch.object(ida_helper.requests, "post", return_value=_Resp({"jsonrpc": "2.0", "id": True, "result": {}})):
                with self.assertRaises(ida_helper.IDAError):
                    ida_helper.Client(port=13337)._post("tools/call", {"name": "server_health"})
            with mock.patch.object(bridge.requests, "post", return_value=_Resp({"jsonrpc": "2.0", "id": True, "result": {}})):
                with self.assertRaises(bridge._IdaFailure):
                    bridge._ida_post("http://127.0.0.1:13337/mcp", "tools/call", {"name": "server_health"})

            with mock.patch.object(
                ida_helper.Client, "_post",
                return_value={"tools": [{"name": "custom_rw", "annotations": {"readOnlyHint": "false"}, "inputSchema": {}}]},
            ):
                cl = ida_helper.Client(port=19999)
                cl.list_tools()
                self.assertFalse(cl._read_only["custom_rw"])
            with mock.patch.object(
                bridge, "_ida_post",
                return_value={"tools": [{"name": "custom_rw", "annotations": {"readOnlyHint": "false"}, "inputSchema": {}}]},
            ):
                bridge._ida_schema_for("http://127.0.0.1:19998/mcp", "custom_rw", {"x": "1"})
                self.assertFalse(bridge._IDA_READ_ONLY_CACHE["http://127.0.0.1:19998/mcp"]["custom_rw"])

            with self.assertRaises(ida_helper.IDAError) as cm_dl:
                ida_helper.Client(port=13337).download_output("http://127.0.0.1:13337/output/foo%0abar.json")
            self.assertEqual("IDA_TRUNCATED", cm_dl.exception.code)

            wrapped_dec = {"structuredContent": {"result": {"addr": "0x1000", "code": "int f() {}"}}}
            with mock.patch.object(bridge, "_ida_call_tool", return_value={"data": {"result": {"addr": "0x1000", "code": "int f() {}"}}, "truncated": False, "download_url": None}):
                res_bdec = bridge.ida_decompile.__wrapped__(target="0x1000", ida_port=13337)
                self.assertEqual("int f() {}", res_bdec["result"]["code"])
            with mock.patch.object(ida_helper.Client, "call_tool", return_value={"data": {"result": {"addr": "0x1000", "code": "int f() {}"}}, "truncated": False}):
                res_cdec = ida_helper.Client(port=13337).decompile("0x1000")
                self.assertEqual("int f() {}", res_cdec["data"]["code"])
            _ = wrapped_dec

        # 5. Sync tally nested envelope/truncation, asm.comment extraction, more:True incomplete, and CLI/bridge banners
        out_c, ok_c, fail_c = ida_sync_core.tally_ida_mutations(
            "comment",
            {"result": {"data": [{"ok": True, "addr": "0x1000"}], "truncated": True}},
            3,
        )
        self.assertEqual(1, ok_c)
        self.assertEqual(2, fail_c)
        self.assertEqual(2, len(out_c))
        self.assertIs(False, out_c[1].get("ok"))
        out_t, ok_t, fail_t = ida_sync_core.tally_ida_mutations(
            "rename",
            {"result": {"func": [{"ok": True, "addr": "0x1000"}], "truncated": True}},
            3,
        )
        self.assertEqual(1, ok_t)
        self.assertEqual(2, fail_t)
        self.assertEqual(2, len(out_t))
        self.assertEqual("asm note", ida_sync_core.extract_disasm_entry_comment({"asm": {"comment": "asm note"}}))
        self.assertEqual("asm note\nextra", ida_sync_core.extract_disasm_entry_comment({"asm": {"lines": [{"comment": "asm note", "comments": ["extra"]}]}}))
        more_payload = {"addr": "0x1000", "code": "int f() {}", "cursor": {"more": True}}
        raw_fmt = bridge.FORMATTERS["ida_decompile"]({"success": True, "result": more_payload}, target="0x1000")
        self.assertIn("(partial)", raw_fmt)
        self.assertIn("stopped early", raw_fmt)
        cli_dec_more = TableFormatter(use_colors=False).format_ida({"kind": "decompile", "data": more_payload})
        self.assertIn("(partial)", cli_dec_more)
        sync_trunc = {"direction": "ghidra-to-ida", "applied": False, "truncated": True, "summary": {"ghidra_truncated": True}, "results": {}, "renames": []}
        self.assertIn("truncated", bridge.FORMATTERS["ida_sync"]({"success": True, "result": sync_trunc}).lower())
        self.assertIn("truncated", TableFormatter(use_colors=False).format_ida({"kind": "sync", "data": sync_trunc}).lower())

        # 6. Export containment, dangling .streaming symlink reclaim, case-insensitive readme, .streaming.lock, marker ordering, max_functions validation
        with tempfile.TemporaryDirectory() as tmp:
            outside = os.path.join(tmp, "outside.c")
            Path(outside).write_text("secret\n", encoding="utf-8")
            bundle = os.path.join(tmp, "bundle")
            os.makedirs(bundle, exist_ok=True)
            link_c = os.path.join(bundle, "bad.c")
            try:
                os.symlink(outside, link_c)
            except OSError:
                link_c = None
            Path(bundle, ".ghydra.json").write_text(json.dumps({"binary": outside, "complete": True}), encoding="utf-8")
            if link_c is not None:
                Path(bundle, "index.jsonl").write_text(json.dumps({"addr": "0x1000", "name": "f", "file_c": "bad.c"}) + "\n", encoding="utf-8")
                st_b = bridge._ida_export_state(bundle)
                self.assertIsNotNone(st_b)
                self.assertFalse(st_b["c_complete"])

            # .streaming.lock does not bypass unowned dir check; lowercase readme.md is preserved
            unowned_dir = os.path.join(tmp, "unowned")
            os.makedirs(unowned_dir, exist_ok=True)
            Path(unowned_dir, ".streaming.lock").write_text("x", encoding="utf-8")
            Path(unowned_dir, "readme.md").write_text("# user readme\n", encoding="utf-8")
            with self.assertRaises(bridge._IdaFailure):
                bridge._ida_guard_unowned_export_dir(unowned_dir, force=False)
            bridge._ida_preserve_unowned_readme(unowned_dir)
            self.assertTrue(os.path.isfile(os.path.join(unowned_dir, "README.md.user")))

            # Dangling .streaming symlink is reclaimed cleanly
            dang_dir = os.path.join(tmp, "dangling")
            os.makedirs(dang_dir, exist_ok=True)
            try:
                os.symlink(os.path.join(tmp, "missing_target"), os.path.join(dang_dir, ".streaming"))
                marker_path, claim_tok = bridge._ida_claim_export_marker(dang_dir, "job-dang")
                self.assertTrue(os.path.isfile(marker_path))
                bridge._ida_release_export_marker(marker_path, claim_tok)
            except OSError:
                pass

            # Synchronous validation & worker marker release ordering
            with mock.patch.dict(os.environ, {"GHYDRA_STATE_DIR": tmp, "GHYDRA_IDA": "1"}, clear=False):
                bad_max = bridge.ida_export_start.__wrapped__(max_functions=False)
                self.assertFalse(bad_max["success"])
                self.assertEqual("IDA_ERROR", bad_max["error"]["code"])

                state_ok = _FakeIDAState(module="ord.exe", md5="44" * 16, base="0x140000000")
                with _ServerFixture(state_ok) as srv_ok:
                    started = bridge.ida_export_start.__wrapped__(ida_port=srv_ok.port, job_id="r24-ord")
                    self.assertTrue(started["success"], started)
                    st_ord = started
                    deadline = time.time() + 5.0
                    while st_ord["result"]["status"] == "running" and time.time() < deadline:
                        time.sleep(0.05)
                        st_ord = bridge.ida_export_status.__wrapped__(job_id="r24-ord")
                    self.assertEqual("done", st_ord["result"]["status"])
                    # As soon as job transitions to done, .streaming is already released
                    self.assertFalse(os.path.lexists(os.path.join(st_ord["result"]["dir"], ".streaming")))
                    self.assertIsNotNone(bridge._ida_export_state(st_ord["result"]["dir"]))




class IdaIdalibCacheTests(unittest.TestCase):
    """An offline idalib export records a base the caller never asked for."""

    def _state(self) -> dict:
        return {
            "idb_path": "/work/target.bin",
            "image_base": "0x400000",
            "complete": True,
            "c_complete": True,
            "functions": ["main"],
            "function_count": 1,
            "include_disasm": True,
        }

    def test_unrequested_base_reuses_the_offline_bundle(self):
        from ghydra.core import ida_sync

        state = self._state()
        self.assertFalse(ida_sync.export_session_matches(state, idb_path="/work/target.bin"))
        self.assertTrue(
            ida_sync.export_session_matches(
                state, idb_path="/work/target.bin", allow_unrequested_base=True
            )
        )
        self.assertFalse(
            ida_sync.export_session_matches(
                state, idb_path="/work/other.bin", allow_unrequested_base=True
            )
        )
        self.assertFalse(
            ida_sync.export_session_matches(
                state, idb_path="/work/target.bin", image_base="0x500000"
            )
        )

    def test_live_matching_stays_strict(self):
        from ghydra.core import ida_sync

        state = self._state()
        self.assertTrue(ida_sync.export_session_matches(state, idb_path="/work/target.bin", image_base="0x400000"))
        self.assertFalse(ida_sync.export_session_matches(state, idb_path="/work/target.bin", image_base="0x401000"))

    def test_idalib_export_path_asks_for_the_relaxed_match(self):
        import inspect

        import ghydra.ida as ida_module

        source = inspect.getsource(ida_module)
        self.assertIn("allow_unrequested_base=True", source)

    def test_idausr_multi_path_instance_discovery_and_override(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2, tempfile.TemporaryDirectory() as ov:
            multi = f"{os.pathsep} {d1} {os.pathsep}{d2}"
            with mock.patch.dict(
                os.environ,
                {"GHYDRA_IDA_INSTANCES_DIR": "", "IDAUSR": multi},
                clear=False,
            ):
                self.assertEqual(
                    Path(d1) / "mcp" / "instances",
                    ida_helper.default_instances_dir(),
                )
                self.assertEqual(
                    os.path.join(d1, "mcp", "instances"),
                    bridge._ida_instances_dir(),
                )

            with mock.patch.dict(
                os.environ,
                {"GHYDRA_IDA_INSTANCES_DIR": ov, "IDAUSR": multi},
                clear=False,
            ):
                self.assertEqual(Path(ov), ida_helper.default_instances_dir())
                self.assertEqual(ov, bridge._ida_instances_dir())

    def test_idalib_script_sets_ida95_decompiler_timeout_safely(self):
        from ghydra.core import ida_sync

        script = ida_sync.IDALIB_EXPORT_SCRIPT
        self.assertIn('hasattr(ida_hexrays, "set_decompiler_timeout")', script)
        self.assertIn("GHYDRA_IDA_DECOMPILE_TIMEOUT_MS", script)
        self.assertEqual(script, bridge._CORE_IDALIB_EXPORT_SCRIPT)


if __name__ == "__main__":
    unittest.main()
