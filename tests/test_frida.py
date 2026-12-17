#!/usr/bin/env python3
"""Offline integration tests for Frida dynamic instrumentation (`frida_*`).

Uses an in-process fake ``frida`` module so no live target or Frida wheel is
needed. Covers core specification/correlation math, opt-in & remote/USB/script
guardrails, JS injection resistance, bridge MCP tools, Click CLI commands,
formatters, and ``doctor.check_frida``.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from click.testing import CliRunner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import bridge_mcp_hydra as bridge  # noqa: E402
from ghydra import doctor  # noqa: E402
from ghydra import frida as frida_helper  # noqa: E402
from ghydra.cli.main import cli  # noqa: E402
from ghydra.config.defaults import GhidraConfig  # noqa: E402
from ghydra.core import frida_trace as frida_core  # noqa: E402
from ghydra.formatters import JSONFormatter, TableFormatter  # noqa: E402


class _FakeScript:
    def __init__(self, source: str, state: dict) -> None:
        self.source = source
        self.state = state
        self._callbacks = {}
        self.unloaded = False
        self.exports_sync = SimpleNamespace(
            mods=lambda: list(self.state["modules"]),
            dump=lambda addr, n: self.state["dump_bytes"][:n],
            get_coverage=lambda: list(self.state["coverage"]),
            getCoverage=lambda: list(self.state["coverage"]),
        )

    def on(self, event_name: str, fn) -> None:
        self._callbacks[event_name] = fn

    def load(self) -> None:
        self.state["scripts_loaded"].append(self.source)
        cb = self._callbacks.get("message")
        if cb:
            for msg in self.state["script_messages"]:
                cb(msg, None)

    def unload(self) -> None:
        self.unloaded = True


class _FakeSession:
    def __init__(self, state: dict) -> None:
        self.state = state
        self.detached = False

    def create_script(self, source: str) -> _FakeScript:
        return _FakeScript(source, self.state)

    def detach(self) -> None:
        self.detached = True


class _FakeDevice:
    def __init__(self, state: dict) -> None:
        self.state = state
        self.resumed = []
        self.killed = []

    def enumerate_processes(self):
        return [SimpleNamespace(pid=p["pid"], name=p["name"]) for p in self.state["processes"]]

    def attach(self, target):
        self.state["attached"].append(target)
        return _FakeSession(self.state)

    def spawn(self, argv):
        self.state["spawned"].append(argv)
        return 4242

    def resume(self, pid: int) -> None:
        self.resumed.append(pid)

    def kill(self, pid: int) -> None:
        self.killed.append(pid)


def _make_fake_frida(state: dict):
    dev = _FakeDevice(state)
    mgr = SimpleNamespace(add_remote_device=lambda spec: dev)
    mod = SimpleNamespace(
        __version__="16.5.9-fake",
        get_local_device=lambda: dev,
        get_usb_device=lambda timeout=5: dev,
        get_device_manager=lambda: mgr,
        get_device=lambda spec, timeout=5: dev,
    )
    return mod, dev


def _sample_state():
    return {
        "processes": [
            {"pid": 1001, "name": "target.exe"},
            {"pid": 2002, "name": "explorer.exe"},
        ],
        "modules": [
            {"name": "target.exe", "base": "0x7ff700000000", "size": 65536, "path": "C:\\bins\\target.exe"},
            {"name": "kernel32.dll", "base": "0x7ff810000000", "size": 131072, "path": "C:\\Windows\\System32\\kernel32.dll"},
        ],
        "coverage": ["0x1000", "0x1040", "0x1080"],
        "dump_bytes": b"DECRYPTED_SECRET\x00\x01\x02\x03",
        "scripts_loaded": [],
        "attached": [],
        "spawned": [],
        "script_messages": [
            {"type": "send", "payload": {"type": "hook_ready", "hook_id": "h0", "target": "rva:0x1000", "addr": "0x7ff700001000"}},
            {"type": "send", "payload": {"type": "event", "event": {"seq": 1, "ts_ms": 100, "tid": 11, "hook_id": "h0", "target": "rva:0x1000", "addr": "0x7ff700001000", "rva": "0x1000", "args": ["secret-key", 16], "retval": "0x1", "phase": "complete"}}},
            {"type": "send", "payload": {"type": "event", "event": {"seq": 2, "ts_ms": 150, "tid": 11, "hook_id": "h0", "target": "rva:0x1000", "addr": "0x7ff700001000", "rva": "0x1000", "args": ["secret-key-2", 32], "retval": "0x0", "phase": "complete"}}},
        ],
    }


class FridaTests(unittest.TestCase):
    def test_core_hook_normalization_js_safety_diff_and_correlation(self):
        with self.assertRaises(ValueError):
            frida_core.validate_capture_id("../escape")
        with self.assertRaises(ValueError):
            frida_core.validate_capture_id(".hidden")
        self.assertEqual("cap_01-a.b", frida_core.validate_capture_id("cap_01-a.b"))

        hooks = frida_core.normalize_hook_specs(
            [
                {"target": "0x140001234", "arg_count": 2, "arg_types": ["utf8", "int"]},
                {"target": "export:CreateFileW"},
                {"target": "kernel32.dll!VirtualAlloc"},
                {"target": "rva:0x2000", "module": "app.exe", "backtrace": True},
            ],
            static_image_base="0x140000000",
            runtime_module_base="0x7ff700000000",
        )
        self.assertEqual(4, len(hooks))
        self.assertEqual("0x1234", hooks[0]["rva"])
        self.assertEqual("0x7ff700001234", hooks[0]["runtime_addr"])
        self.assertEqual("0x140002000", hooks[3]["static_addr"])
        self.assertTrue(hooks[3]["backtrace"])

        # Adversarial hook string must be serialized as JSON, never executed as raw JS.
        tricky = frida_core.normalize_hook_specs([{"target": 'export:foo"); evil();//'}])
        js = frida_core.build_capture_agent_js(tricky, stalker_module="target.exe", max_events=25)
        self.assertIn("var CONFIG = {", js)
        self.assertIn('"max_events":25', js)
        self.assertIn(json.dumps('foo"); evil();//'), js)

        cap_a = {
            "id": "a",
            "runtime_module_base": "0x7ff700000000",
            "events": [
                {"ts_ms": 10, "tid": 1, "target": "rva:0x1000", "rva": "0x1000", "args": ["pw1"], "retval": "0x0"},
            ],
            "coverage_rvas": ["0x1000"],
        }
        cap_b = {
            "id": "b",
            "runtime_module_base": "0x7ff700000000",
            "events": [
                {"ts_ms": 10, "tid": 1, "target": "rva:0x1000", "rva": "0x1000", "args": ["pw2"], "retval": "0x1"},
                {"ts_ms": 20, "tid": 2, "target": "export:auth_ok", "rva": "0x1500", "args": [], "retval": "0x1"},
            ],
            "coverage_rvas": ["0x1000", "0x1500"],
        }
        diff = frida_core.compare_process_captures(cap_a, cap_b)
        self.assertEqual([], diff["only_in_a"])
        self.assertEqual(["export:auth_ok"], diff["only_in_b"])
        self.assertEqual(1, len(diff["retval_diffs"]))
        self.assertEqual(["0x1500"], diff["coverage_only_b"])

        corr = frida_core.correlate_capture_with_static(
            cap_b,
            "0x140000000",
            [{"address": "140001000", "name": "check_pw", "size": 0x80}],
        )
        self.assertEqual(2, corr["matched_annotations"])
        self.assertEqual("0x140001000", corr["annotations"][0]["static_addr"])
        self.assertEqual("check_pw", corr["annotations"][0]["function"])
        self.assertIn("Frida observed 1x", corr["annotations"][0]["comment"])

    def test_opt_in_remote_usb_and_script_guardrails(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GHYDRA_FRIDA", None)
            os.environ.pop("GHYDRA_FRIDA_DEVICE", None)
            os.environ.pop("GHYDRA_FRIDA_ALLOW_REMOTE", None)
            os.environ.pop("GHYDRA_FRIDA_ALLOW_USB", None)
            os.environ.pop("GHYDRA_FRIDA_ALLOW_CUSTOM_SCRIPT", None)

            with self.assertRaises(frida_helper.FridaError) as dis:
                frida_helper.list_processes()
            self.assertEqual("FRIDA_DISABLED", dis.exception.code)

            st_dis = bridge.frida_processes.__wrapped__()
            self.assertFalse(st_dis["success"])
            self.assertEqual("FRIDA_DISABLED", st_dis["error"]["code"])

        with mock.patch.dict(os.environ, {"GHYDRA_FRIDA": "1"}, clear=False):
            with self.assertRaises(frida_helper.FridaError) as rem:
                frida_helper.list_processes(device="10.0.0.5:27042")
            self.assertEqual("FRIDA_REMOTE_REFUSED", rem.exception.code)

            with self.assertRaises(frida_helper.FridaError) as usb:
                frida_helper.list_processes(device="usb")
            self.assertEqual("FRIDA_REMOTE_REFUSED", usb.exception.code)

            with self.assertRaises(frida_helper.FridaError) as scr:
                frida_helper.run_custom_script("1001", "send(1);")
            self.assertEqual("FRIDA_SCRIPT_REFUSED", scr.exception.code)

            scr_b = bridge.frida_script.__wrapped__(target="1001", script_source="send(1);")
            self.assertFalse(scr_b["success"])
            self.assertEqual("FRIDA_SCRIPT_REFUSED", scr_b["error"]["code"])

            with mock.patch.dict(sys.modules, {"frida": None}):
                with self.assertRaises(frida_helper.FridaError) as mis:
                    frida_helper.list_processes()
                self.assertEqual("FRIDA_MISSING", mis.exception.code)
                self.assertFalse(frida_helper.check_frida_available()["available"])

    def test_end_to_end_capture_compare_correlate_dump_and_cli(self):
        state = _sample_state()
        fake_frida, dev = _make_fake_frida(state)
        runner = CliRunner()

        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "GHYDRA_FRIDA": "1",
                "GHYDRA_STATE_DIR": tmp,
            }
            with mock.patch.dict(os.environ, env, clear=False), \
                 mock.patch.dict(sys.modules, {"frida": fake_frida}):

                # 1. MCP status, processes, modules
                st = bridge.frida_status.__wrapped__()
                self.assertTrue(st["success"])
                self.assertTrue(st["result"]["backend"]["available"])
                self.assertIn("Frida status:", bridge.FORMATTERS["frida_status"](st))

                procs = bridge.frida_processes.__wrapped__(filter_pattern="target")
                self.assertTrue(procs["success"])
                self.assertEqual(1, procs["result"]["count"])

                mods = bridge.frida_modules.__wrapped__(target="1001", filter_pattern="target")
                self.assertTrue(mods["success"])
                self.assertEqual("0x7ff700000000", mods["result"]["modules"][0]["base"])

                # 2. MCP capture (with Stalker) & persisted list
                cap1 = bridge.frida_capture.__wrapped__(
                    target="1001",
                    hooks_json='[{"target": "0x140001000", "arg_types": ["utf8", "int"]}]',
                    duration_sec=0.05,
                    scenario="bad-pw",
                    stalker_module="target.exe",
                    capture_id="cap-bad",
                    static_image_base="0x140000000",
                    runtime_module_base="0x7ff700000000",
                )
                self.assertTrue(cap1["success"], cap1)
                self.assertEqual(2, cap1["result"]["summary"]["event_count"])
                self.assertEqual(3, cap1["result"]["summary"]["coverage_block_count"])

                # Second capture with spawn & extra call for diff
                state["script_messages"] = state["script_messages"] + [
                    {"type": "send", "payload": {"type": "event", "event": {"seq": 3, "ts_ms": 200, "tid": 11, "hook_id": "h1", "target": "export:auth_pass", "addr": "0x7ff700002000", "rva": "0x2000", "args": [], "retval": "0x1", "phase": "complete"}}},
                ]
                cap2 = bridge.frida_capture.__wrapped__(
                    target="/bins/target.exe",
                    hooks_json="rva:0x1000,export:auth_pass",
                    duration_sec=0.05,
                    spawn=True,
                    scenario="good-pw",
                    capture_id="cap-good",
                    static_image_base="0x140000000",
                    runtime_module_base="0x7ff700000000",
                )
                self.assertTrue(cap2["success"], cap2)
                self.assertTrue(state["spawned"])
                self.assertTrue(dev.resumed)
                self.assertTrue(dev.killed)

                caps = bridge.frida_captures.__wrapped__()
                self.assertEqual(2, caps["result"]["count"])

                diff = bridge.frida_compare.__wrapped__(capture_a="cap-bad", capture_b="cap-good")
                self.assertTrue(diff["success"])
                self.assertEqual(["export:auth_pass"], diff["result"]["only_in_b"])

                # 3. Correlate & annotate Ghidra
                patched = []

                def _fake_safe_get(port, endpoint, params=None):
                    if endpoint == "program":
                        return {"success": True, "result": {"name": "target.exe", "imageBase": "140000000"}}
                    if endpoint == "functions":
                        return {"success": True, "result": [{"address": "140001000", "name": "verify_pw", "size": 64}]}
                    return {}

                def _fake_safe_patch(port, endpoint, data):
                    patched.append((endpoint, data))
                    return {"success": True}

                with mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                     mock.patch.object(bridge, "safe_get", side_effect=_fake_safe_get), \
                     mock.patch.object(bridge, "safe_patch", side_effect=_fake_safe_patch):
                    corr = bridge.frida_correlate.__wrapped__(capture_id="cap-good", apply_comments=True)
                self.assertTrue(corr["success"], corr)
                self.assertEqual(2, corr["result"]["applied_comments"])
                self.assertEqual("functions/0x140001000", patched[0][0])

                # 4. Dump memory & custom script (with opt-in)
                dmp = bridge.frida_dump_memory.__wrapped__(target="1001", address="0x7ff700005000", size=16)
                self.assertTrue(dmp["success"], dmp)
                self.assertEqual(16, dmp["result"]["actual_size"])
                self.assertEqual(hashlib.sha256(state["dump_bytes"][:16]).hexdigest(), dmp["result"]["sha256"])

                with mock.patch.dict(os.environ, {"GHYDRA_FRIDA_ALLOW_CUSTOM_SCRIPT": "1"}, clear=False):
                    scr = bridge.frida_script.__wrapped__(target="1001", script_source="send({ok:true});", duration_sec=0.01)
                self.assertTrue(scr["success"], scr)
                self.assertGreaterEqual(scr["result"]["message_count"], 1)

                # 5. CLI & formatters + doctor
                res_st = runner.invoke(cli, ["--json", "frida", "status"])
                self.assertEqual(0, res_st.exit_code, res_st.output)
                self.assertTrue(json.loads(res_st.output)["data"]["backend"]["available"])

                res_tbl = runner.invoke(cli, ["frida", "captures"])
                self.assertEqual(0, res_tbl.exit_code, res_tbl.output)
                self.assertIn("cap-good", res_tbl.output)

                tbl = TableFormatter(use_colors=False)
                jsf = JSONFormatter()
                for kind, data in (
                    ("status", {"config": {"enabled": True, "device": "local"}, "backend": {"available": True, "detail": "ok"}}),
                    ("processes", procs["result"]),
                    ("modules", mods["result"]),
                    ("capture", cap1["result"]),
                    ("captures", caps["result"]),
                    ("compare", diff["result"]),
                    ("correlate", corr["result"]),
                    ("dump_memory", dmp["result"]),
                ):
                    self.assertTrue(tbl.format_frida({"kind": kind, "data": data}).strip())
                    self.assertTrue(json.loads(jsf.format_frida({"kind": kind, "data": data})))

                chk = doctor.check_frida(GhidraConfig(frida_enabled=True))
                self.assertEqual(doctor.STATUS_OK, chk.status)

                # 6. Bridge FORMATTERS and tool parameter hygiene
                frida_tools = [name for name in bridge._tool_catalog() if name.startswith("frida_")]
                self.assertEqual(9, len(frida_tools))
                for tname in frida_tools:
                    self.assertIn(tname, bridge.FORMATTERS)




class FridaVersionCompatibilityTests(unittest.TestCase):
    """Frida 17 dropped the static ``Module``/``Memory`` helpers the agent used."""

    def test_agent_resolves_exports_without_static_helpers(self):
        hooks = frida_core.normalize_hook_specs(
            [
                {"target": "kernel32.dll!VirtualAlloc", "module": "kernel32.dll"},
                {"target": "export:CreateFileW"},
            ]
        )
        js = frida_core.build_capture_agent_js(hooks)
        self.assertIn("function findExport(modName, symName)", js)
        self.assertIn("Process.findModuleByName(modName)", js)
        self.assertIn("m.findExportByName(symName)", js)
        self.assertIn("Module.findGlobalExportByName", js)
        self.assertIn("typeof Module.findExportByName === 'function'", js)
        self.assertNotIn("Module.findExportByName(h.module", js)

    def test_dump_script_uses_native_pointer_read(self):
        import inspect

        for module in (frida_helper, bridge):
            source = inspect.getsource(module)
            self.assertNotIn("Memory.readByteArray(ptr(a), n)", source, module.__name__)
            self.assertIn("ptr(a).readByteArray(n)", source, module.__name__)

    def test_static_address_hook_with_rva_resolves_through_module_base(self):
        hooks = frida_core.normalize_hook_specs(
            [{"target": "0x7ff700001234", "module": "target.exe"}],
            static_image_base="0x7ff700000000",
        )
        self.assertEqual("address", hooks[0]["kind"])
        self.assertEqual("0x1234", hooks[0]["rva"])
        js = frida_core.build_capture_agent_js(hooks)
        self.assertIn("if (h.rva) {", js)
        self.assertIn("if (m) return m.base.add(ptr(h.rva));", js)

    def test_stalker_compile_events_use_the_block_start(self):
        js = frida_core.build_capture_agent_js(
            [{"target": "export:foo"}], stalker_module="target.exe"
        )
        self.assertIn("var p = ptr(ev[0]);", js)
        self.assertNotIn("var p = ptr(ev[1]);", js)




class ConfigLoaderAllowlistTests(unittest.TestCase):
    """``ConfigManager.load`` must not swallow the frida/emu sections."""

    def test_frida_and_emu_sections_survive_the_key_filter(self):
        from ghydra.config.config_manager import ConfigManager

        payload = {
            "default_port": 8193,
            "frida": {"enabled": True, "allow_custom_script": False, "device": "local"},
            "emu": {"enabled": True, "max_steps": 1234, "timeout_sec": 2.5, "backend": "unicorn"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(json.dumps(payload), encoding="utf-8")
            with mock.patch.object(ConfigManager, "CONFIG_DIR", Path(tmp)), \
                 mock.patch.object(ConfigManager, "CONFIG_FILE", cfg_path):
                with mock.patch.dict(os.environ, {"GHYDRA_FRIDA_ALLOW_CUSTOM_SCRIPT": "1"}, clear=False):
                    loaded = ConfigManager.load()

        self.assertEqual(8193, loaded.default_port)
        self.assertTrue(loaded.frida_enabled)
        self.assertFalse(loaded.frida_allow_custom_script)
        self.assertTrue(loaded.emu_enabled)
        self.assertEqual(1234, loaded.emu_max_steps)
        self.assertEqual(2.5, loaded.emu_timeout_sec)
        self.assertEqual("unicorn", loaded.emu_backend)

        self.assertEqual("local", loaded.frida_section()["device"])
        self.assertIs(False, loaded.frida_section()["allow_custom_script"])
        self.assertEqual(1234, loaded.emu_section()["max_steps"])
        self.assertEqual("unicorn", loaded.emu_section()["backend"])

    def test_flat_frida_and_emu_keys_are_accepted(self):
        from ghydra.config.config_manager import ConfigManager

        payload = {"frida_enabled": True, "emu_backend": "qiling", "emu_max_steps": 42}
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(json.dumps(payload), encoding="utf-8")
            with mock.patch.object(ConfigManager, "CONFIG_DIR", Path(tmp)), \
                 mock.patch.object(ConfigManager, "CONFIG_FILE", cfg_path):
                loaded = ConfigManager.load()

        self.assertTrue(loaded.frida_enabled)
        self.assertEqual("qiling", loaded.emu_backend)
        self.assertEqual(42, loaded.emu_max_steps)

    def test_unset_defaults_let_env_select_usb_device_and_emu_limits(self):
        from ghydra import emu as emu_helper
        from ghydra.config.config_manager import ConfigManager

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "missing.json"
            with mock.patch.object(ConfigManager, "CONFIG_DIR", Path(tmp)), \
                 mock.patch.object(ConfigManager, "CONFIG_FILE", cfg_path):
                loaded = ConfigManager.load()

        self.assertEqual({}, loaded.frida_section())
        self.assertEqual({}, loaded.emu_section())

        with mock.patch.dict(
            os.environ,
            {
                "GHYDRA_FRIDA": "1",
                "GHYDRA_FRIDA_DEVICE": "usb",
                "GHYDRA_FRIDA_ALLOW_USB": "1",
                "GHYDRA_EMU": "1",
                "GHYDRA_EMU_MAX_STEPS": "5000",
                "GHYDRA_EMU_TIMEOUT": "3.5",
                "GHYDRA_EMU_BACKEND": "unicorn",
            },
            clear=False,
        ):
            fcfg = frida_helper.resolve_config(loaded.frida_section())
            ecfg = emu_helper.resolve_config(loaded.emu_section())

        self.assertEqual("usb", fcfg["device"])
        self.assertTrue(fcfg["allow_usb"])
        self.assertEqual(5000, ecfg["max_steps"])
        self.assertEqual(3.5, ecfg["timeout_sec"])
        self.assertEqual("unicorn", ecfg["backend"])

    def test_correlate_scopes_rva_annotations_and_coverage_by_module(self):
        # Agent JS preserves module identity in hook_ready and _ghydraCall payloads.
        hooks = frida_core.normalize_hook_specs(
            [{"target": "rva:0x1000"}, {"target": "rva:0x1000", "module": "helper.dll"}],
            module_name="app.exe",
        )
        js = frida_core.build_capture_agent_js(hooks, stalker_module="helper.dll")
        self.assertIn("module: resolvedMod || null", js)

        mixed_capture = {
            "id": "cap-mixed-mod",
            "module_name": "app.exe",
            "stalker_module": "helper.dll",
            "runtime_module_base": "0x7ff700000000",
            "hooks": [
                {"id": "h0", "target": "rva:0x1000", "module": "app.exe"},
                {"id": "h1", "target": "rva:0x1000", "module": "helper.dll"},
            ],
            "events": [
                {
                    "ts_ms": 100, "tid": 1, "hook_id": "h0", "target": "rva:0x1000",
                    "module": "app.exe", "rva": "0x1000", "args": ["from-exe"], "retval": "0x1",
                },
                {
                    "ts_ms": 105, "tid": 1, "hook_id": "h1", "target": "rva:0x1000",
                    "module": "helper.dll", "rva": "0x1000", "args": ["from-dll"], "retval": "0x2",
                },
            ],
            "coverage_rvas": ["0x1000", "0x1040"],
        }

        # When scoped to app.exe, helper.dll events and Stalker coverage are excluded.
        scoped = frida_core.correlate_capture_with_static(
            mixed_capture,
            "0x140000000",
            [{"address": "140001000", "name": "exe_entry", "size": 0x80}],
            program_name="app.exe",
            executable_path="/samples/app.exe",
        )
        self.assertEqual(1, scoped["matched_annotations"])
        self.assertEqual(1, scoped["annotations"][0]["call_count"])
        self.assertEqual("app.exe", scoped["annotations"][0]["module"])
        self.assertEqual("exe_entry", scoped["annotations"][0]["function"])
        self.assertIn("from-exe", scoped["annotations"][0]["comment"])
        self.assertNotIn("from-dll", scoped["annotations"][0]["comment"])
        self.assertEqual(1, scoped["skipped_other_modules"])
        self.assertEqual(["helper.dll"], scoped["skipped_modules"])
        self.assertEqual(0, scoped["coverage_block_count"])

        # Without program_name, distinct modules remain separated rather than merging into 2x.
        unscoped = frida_core.correlate_capture_with_static(
            mixed_capture,
            "0x140000000",
            [{"address": "140001000", "name": "exe_entry", "size": 0x80}],
        )
        self.assertEqual(2, unscoped["matched_annotations"])
        self.assertEqual([1, 1], [row["call_count"] for row in unscoped["annotations"]])
        self.assertEqual({"app.exe", "helper.dll"}, {row["module"] for row in unscoped["annotations"]})

        # Driver correlate_to_ghidra and bridge frida_correlate pass /program identity through.
        class _Client:
            def get(self, endpoint, params=None):
                if endpoint == "program":
                    return {
                        "success": True,
                        "result": {"name": "app.exe", "executablePath": "C:\\bins\\app.exe", "imageBase": "0x140000000"},
                    }
                if endpoint == "functions":
                    return {"success": True, "result": [{"address": "140001000", "name": "exe_entry", "size": 0x80}]}
                raise AssertionError(endpoint)

        with mock.patch("ghydra.frida.load_capture", return_value=mixed_capture):
            drv_corr = frida_helper.correlate_to_ghidra(_Client(), "cap-mixed-mod", apply_comments=False)
        self.assertEqual(1, drv_corr["matched_annotations"])
        self.assertEqual(1, drv_corr["skipped_other_modules"])

        def _fake_safe_get(_port, endpoint, params=None):
            return _Client().get(endpoint, params)

        with mock.patch.object(bridge, "_frida_load_capture", return_value=mixed_capture), \
             mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
             mock.patch.object(bridge, "safe_get", side_effect=_fake_safe_get):
            br_corr = bridge.frida_correlate.__wrapped__(capture_id="cap-mixed-mod", apply_comments=False)
        self.assertTrue(br_corr["success"], br_corr)
        self.assertEqual(1, br_corr["result"]["matched_annotations"])
        self.assertEqual(1, br_corr["result"]["skipped_other_modules"])

        # Ambiguous event without module/hook_id on multi-module target must not fall back to capture_module.
        ambig_cap = {
            "id": "cap-ambig",
            "module_name": "app.exe",
            "hooks": [
                {"id": "h0", "target": "rva:0x1000", "module": "app.exe"},
                {"id": "h1", "target": "rva:0x1000", "module": "helper.dll"},
            ],
            "events": [
                {"ts_ms": 100, "tid": 1, "target": "rva:0x1000", "rva": "0x1000", "args": ["ambig"]},
            ],
        }
        ambig_corr = frida_core.correlate_capture_with_static(
            ambig_cap, "0x140000000", [], program_name="app.exe"
        )
        self.assertEqual(0, ambig_corr["matched_annotations"])
        self.assertEqual(1, ambig_corr["skipped_other_modules"])

        # Real /program emits executable under `path` (e.g. when renamed in Ghidra project).
        renamed_resp_data = {
            "name": "analysis_copy",
            "path": "C:\\bins\\app.exe",
            "imageBase": "0x140000000",
        }

        class _RenamedClient:
            def get(self, endpoint, params=None):
                if endpoint == "program":
                    return {"success": True, "result": renamed_resp_data}
                if endpoint == "functions":
                    return {"success": True, "result": [{"address": "140001000", "name": "exe_entry", "size": 0x80}]}
                raise AssertionError(endpoint)

        with mock.patch("ghydra.frida.load_capture", return_value=mixed_capture):
            ren_drv = frida_helper.correlate_to_ghidra(_RenamedClient(), "cap-mixed-mod", apply_comments=False)
        self.assertEqual(1, ren_drv["matched_annotations"])
        self.assertEqual(1, ren_drv["skipped_other_modules"])

        with mock.patch.object(bridge, "_frida_load_capture", return_value=mixed_capture), \
             mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
             mock.patch.object(bridge, "safe_get", side_effect=lambda _p, ep, params=None: _RenamedClient().get(ep, params)):
            ren_br = bridge.frida_correlate.__wrapped__(capture_id="cap-mixed-mod", apply_comments=False)
        self.assertTrue(ren_br["success"], ren_br)
        self.assertEqual(1, ren_br["result"]["matched_annotations"])
        self.assertEqual(1, ren_br["result"]["skipped_other_modules"])

        # Forwarded export (kernel32.dll!CreateFileW -> KernelBase.dll) resolves owning module via findModuleByAddress.
        fwd_hooks = frida_core.normalize_hook_specs([{"target": "kernel32.dll!CreateFileW"}])
        fwd_js = frida_core.build_capture_agent_js(fwd_hooks)
        self.assertIn("Process.findModuleByAddress(addr)", fwd_js)
        self.assertNotIn("if (!resolvedMod)", fwd_js.split("Process.findModuleByAddress(addr)")[0])
        self.assertIn("rva: resolvedRva", fwd_js)

        fwd_capture = {
            "id": "cap-fwd",
            "runtime_module_base": "0x7ff820000000",
            "hooks": [{"id": "h0", "target": "kernel32.dll!CreateFileW", "module": "kernel32.dll"}],
            "events": [
                {
                    "ts_ms": 100, "tid": 1, "hook_id": "h0",
                    "target": "kernel32.dll!CreateFileW",
                    "module": "KernelBase.dll",
                    "addr": "0x7ff820001200",
                    "args": ["foo.txt"],
                },
            ],
        }
        kb_corr = frida_core.correlate_capture_with_static(
            fwd_capture, "0x180000000", [], program_name="KernelBase.dll"
        )
        self.assertEqual(1, kb_corr["matched_annotations"])
        self.assertEqual("0x180001200", kb_corr["annotations"][0]["static_addr"])
        self.assertEqual("KernelBase.dll", kb_corr["annotations"][0]["module"])
        self.assertIn("mod=KernelBase.dll", kb_corr["annotations"][0]["comment"])

        k32_corr = frida_core.correlate_capture_with_static(
            fwd_capture, "0x180000000", [], program_name="kernel32.dll"
        )
        self.assertEqual(0, k32_corr["matched_annotations"])
        self.assertEqual(1, k32_corr["skipped_other_modules"])

        # Unscoped legacy single-module capture without module_name preserves runtime_module_base fallback.
        legacy_single = {
            "id": "cap-legacy-single",
            "runtime_module_base": "0x7ff810000000",
            "events": [
                {"ts_ms": 100, "tid": 1, "target": "helper.dll!foo", "addr": "0x7ff810001234", "args": [1]},
            ],
        }
        leg_corr = frida_core.correlate_capture_with_static(legacy_single, "0x180000000", [])
        self.assertEqual(1, leg_corr["matched_annotations"])
        self.assertEqual("0x180001234", leg_corr["annotations"][0]["static_addr"])
        self.assertEqual("helper.dll", leg_corr["annotations"][0]["module"])

        # Unscoped multi-module capture without module_name must NOT reuse one runtime_module_base across modules.
        legacy_multi = {
            "id": "cap-legacy-multi",
            "runtime_module_base": "0x7ff810000000",
            "events": [
                {"ts_ms": 100, "tid": 1, "target": "app.exe!main", "addr": "0x7ff810001000"},
                {"ts_ms": 105, "tid": 1, "target": "helper.dll!foo", "addr": "0x7ff820001234"},
            ],
        }
        multi_corr = frida_core.correlate_capture_with_static(legacy_multi, "0x180000000", [])
        self.assertEqual(0, multi_corr["matched_annotations"])
        self.assertEqual(2, multi_corr["skipped_other_modules"])


if __name__ == "__main__":
    unittest.main()
