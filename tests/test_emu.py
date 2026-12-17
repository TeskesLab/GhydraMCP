#!/usr/bin/env python3
"""Offline integration tests for CPU micro-emulator sandbox (`emu_*`).

Uses an in-process fake ``unicorn`` module so no native Unicorn build is needed.
Covers architecture/Ghidra language-ID mapping, calling conventions, dirty buffer
ASCII/UTF-16LE string recovery, step/timeout guardrails, Ghidra slice pull &
comment annotation, bridge MCP tools, Click CLI, formatters, and ``doctor.check_emu``.
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from click.testing import CliRunner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import bridge_mcp_hydra as bridge  # noqa: E402
from ghydra import doctor  # noqa: E402
from ghydra import emu as emu_helper  # noqa: E402
from ghydra.cli.main import cli  # noqa: E402
from ghydra.config.defaults import GhidraConfig  # noqa: E402
from ghydra.core import emu_core  # noqa: E402
from ghydra.formatters import JSONFormatter, TableFormatter  # noqa: E402


class _FakeUc:
    def __init__(self, arch, mode, state: dict) -> None:
        self.arch = arch
        self.mode = mode
        self.state = state
        self.mem: dict[int, bytearray] = {}
        self.regs: dict[int, int] = {}
        self.hooks = []
        self.stopped = False

    def mem_map(self, addr: int, size: int) -> None:
        self.mem[addr] = bytearray(size)

    def mem_write(self, addr: int, data: bytes) -> None:
        pos = 0
        while pos < len(data):
            cur = addr + pos
            written = False
            for base, buf in self.mem.items():
                if base <= cur < base + len(buf):
                    off = cur - base
                    chunk = min(len(buf) - off, len(data) - pos)
                    buf[off : off + chunk] = data[pos : pos + chunk]
                    pos += chunk
                    written = True
                    break
            if not written:
                raise RuntimeError(f"Unmapped write at {hex(cur)}")

    def mem_read(self, addr: int, size: int) -> bytes:
        out = bytearray()
        while len(out) < size:
            cur = addr + len(out)
            read_any = False
            for base, buf in self.mem.items():
                if base <= cur < base + len(buf):
                    off = cur - base
                    chunk = min(len(buf) - off, size - len(out))
                    out.extend(buf[off : off + chunk])
                    read_any = True
                    break
            if not read_any:
                raise RuntimeError(f"Unmapped read at {hex(cur)}")
        return bytes(out)

    def reg_write(self, reg_id: int, value: int) -> None:
        self.regs[reg_id] = int(value)

    def reg_read(self, reg_id: int) -> int:
        return self.regs.get(reg_id, 0)

    def hook_add(self, hook_type: int, callback) -> int:
        self.hooks.append((hook_type, callback))
        return len(self.hooks)

    def emu_stop(self) -> None:
        self.stopped = True

    def emu_start(self, begin: int, until: int, timeout: int = 0, count: int = 0) -> None:
        self.stopped = False
        code_hooks = [cb for ht, cb in self.hooks if ht == 4]
        mem_hooks = [cb for ht, cb in self.hooks if ht == 2048]
        # Set return register RAX (1) = 0x1337, RIP (2) = end, and write decoded secret bytes
        self.regs[1] = 0x1337
        self.regs[2] = until
        secret = b"FLAG{decrypted_secret}\x00" + "WSECRET\x00".encode("utf-16-le")
        target_buf = 0x20000000
        if target_buf in self.mem:
            self.mem[target_buf][:len(secret)] = secret
        for cb in code_hooks:
            cb(self, begin, 4, None)
            if self.stopped:
                break
        if not self.stopped:
            for mcb in mem_hooks:
                mcb(self, 0, target_buf, len(secret), 0, None)
        if not self.stopped:
            for cb in code_hooks:
                cb(self, emu_core.EMU_RETURN_SENTINEL, 1, None)
                if self.stopped:
                    break


def _make_fake_unicorn(state: dict):
    x86_const = SimpleNamespace(
        UC_X86_REG_RAX=1, UC_X86_REG_RIP=2, UC_X86_REG_RSP=3,
        UC_X86_REG_RDI=4, UC_X86_REG_RSI=5, UC_X86_REG_RDX=6,
        UC_X86_REG_RCX=7, UC_X86_REG_R8=8, UC_X86_REG_R9=9,
        UC_X86_REG_EAX=1, UC_X86_REG_EIP=2, UC_X86_REG_ESP=3,
    )
    arm64_const = SimpleNamespace(
        UC_ARM64_REG_X0=1, UC_ARM64_REG_PC=2, UC_ARM64_REG_SP=3, UC_ARM64_REG_X30=30,
    )
    uc_mod = SimpleNamespace(
        __version__="2.1.1-fake",
        UC_ARCH_X86=4, UC_ARCH_ARM=1, UC_ARCH_ARM64=2, UC_ARCH_MIPS=3, UC_ARCH_RISCV=8,
        UC_MODE_32=4, UC_MODE_64=8, UC_MODE_ARM=0, UC_MODE_THUMB=16,
        UC_MODE_MIPS32=4, UC_MODE_MIPS64=8, UC_MODE_RISCV32=4, UC_MODE_RISCV64=8,
        UC_MODE_BIG_ENDIAN=0x40000000, UC_MODE_LITTLE_ENDIAN=0,
        UC_HOOK_CODE=4, UC_HOOK_MEM_WRITE=2048,
        x86_const=x86_const,
        arm64_const=arm64_const,
        Uc=lambda arch, mode: _FakeUc(arch, mode, state),
    )
    return uc_mod, x86_const, arm64_const


class EmuTests(unittest.TestCase):
    def test_core_arch_mapping_validation_and_string_extraction(self):
        self.assertEqual("x86_64", emu_core.normalize_arch("x86:LE:64:default")["arch"])
        self.assertEqual("arm64", emu_core.normalize_arch("AARCH64:LE:64:v8A")["arch"])
        self.assertEqual("arm_thumb", emu_core.normalize_arch("ARM:LE:32:v7:Thumb")["arch"])
        self.assertEqual("mips32", emu_core.normalize_arch("MIPS:BE:32:default")["arch"])
        self.assertEqual("be", emu_core.normalize_arch("MIPS:BE:32:default")["endian"])
        self.assertEqual("riscv64", emu_core.normalize_arch("RISCV:LE:64:default")["arch"])

        with self.assertRaises(ValueError):
            emu_core.normalize_arch("unknown-cpu")

        cc_win = emu_core.calling_convention_for("x86_64", os_hint="windows")
        self.assertEqual(["rcx", "rdx", "r8", "r9"], cc_win["arg_regs"])
        cc_sysv = emu_core.calling_convention_for("x86:LE:64:default")
        self.assertEqual(["rdi", "rsi", "rdx", "rcx", "r8", "r9"], cc_sysv["arg_regs"])

        req = emu_core.validate_emu_request(
            "48 89 f8 c3", "x86_64", "0x140001000",
            regs='{"rdi": "0x20"}',
            mem_writes='[{"address": "0x20001000", "text": "hello"}]',
            args='[42, "input"]',
            max_steps=500, timeout_sec=2.0,
        )
        self.assertEqual(b"\x48\x89\xf8\xc3", req["code_bytes"])
        self.assertEqual(0x20, req["regs"]["rdi"])
        self.assertEqual(b"hello\x00", req["mem_writes"][0]["bytes"])

        with self.assertRaises(ValueError):
            emu_core.validate_emu_request("c3", "x86_64", "0x1000", max_steps=emu_core.MAX_EMU_STEPS + 1)
        with self.assertRaises(ValueError):
            emu_core.validate_emu_request("zz", "x86_64", "0x1000")

        strs = emu_core.extract_readable_strings({
            "0x20000000": b"\x00abcd\x00" + "DECODED_W\x00".encode("utf-16-le"),
        })
        texts = [(s["encoding"], s["text"]) for s in strs]
        self.assertIn(("ascii", "abcd"), texts)
        self.assertIn(("utf16le", "DECODED_W"), texts)

    def test_opt_in_and_missing_engine_guardrails(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GHYDRA_EMU", None)
            with self.assertRaises(emu_helper.EmuError) as dis:
                emu_helper.emulate_bytes("c3", "x86_64", "0x1000")
            self.assertEqual("EMU_DISABLED", dis.exception.code)
            b_dis = bridge.emu_run.__wrapped__(code_hex="c3", arch="x86_64", base_addr="0x1000")
            self.assertFalse(b_dis["success"])
            self.assertEqual("EMU_DISABLED", b_dis["error"]["code"])

        with mock.patch.dict(os.environ, {"GHYDRA_EMU": "1"}, clear=False):
            with mock.patch.dict(sys.modules, {"unicorn": None}):
                with self.assertRaises(emu_helper.EmuError) as mis:
                    emu_helper.emulate_bytes("c3", "x86_64", "0x1000")
                self.assertEqual("EMU_MISSING", mis.exception.code)
                self.assertFalse(emu_helper.check_emu_available()["available"])

    def test_end_to_end_emu_run_function_trace_cli_and_doctor(self):
        uc_mod, x86_const, arm64_const = _make_fake_unicorn({})
        runner = CliRunner()

        with mock.patch.dict(os.environ, {"GHYDRA_EMU": "1"}, clear=False), \
             mock.patch.dict(sys.modules, {
                 "unicorn": uc_mod,
                 "unicorn.x86_const": x86_const,
                 "unicorn.arm64_const": arm64_const,
             }):
            st = bridge.emu_status.__wrapped__()
            self.assertTrue(st["success"])
            self.assertTrue(st["result"]["backend"]["available"])
            self.assertIn("Emulator status:", bridge.FORMATTERS["emu_status"](st))

            r1 = bridge.emu_run.__wrapped__(
                code_hex="48c7c037130000c3",
                arch="x86_64",
                base_addr="0x140001000",
                args_json='[{"out_len": 128}, 16]',
                max_steps=100,
                timeout_sec=2.0,
            )
            self.assertTrue(r1["success"], r1)
            self.assertEqual("returned", r1["result"]["stop_reason"])
            self.assertEqual("0x1337", r1["result"]["return_value"])
            found_texts = [s["text"] for s in r1["result"]["decoded_strings"]]
            self.assertIn("FLAG{decrypted_secret}", found_texts)
            self.assertIn("WSECRET", found_texts)

            patched = []

            def _fake_get(port, endpoint, params=None):
                if endpoint == "program":
                    return {"success": True, "result": {"languageId": "x86:LE:64:default"}}
                if endpoint.startswith("functions/"):
                    return {"success": True, "result": {"name": "decrypt_str", "address": "0x140002000", "size": 32}}
                if endpoint.startswith("memory/"):
                    if endpoint == "memory/read":
                        raise AssertionError("emu must use GET /memory/{address}, not /memory/read")
                    self.assertTrue(endpoint.startswith("memory/0x140002000"), endpoint)
                    return {"success": True, "result": {"hexBytes": "4889f8c390909090"}}
                return {}

            def _fake_patch(port, endpoint, data):
                patched.append((endpoint, data))
                return {"success": True}

            with mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                 mock.patch.object(bridge, "safe_get", side_effect=_fake_get), \
                 mock.patch.object(bridge, "safe_patch", side_effect=_fake_patch):
                rfn = bridge.emu_function.__wrapped__(
                    address="0x140002000",
                    args_json='[{"out_len": 128}]',
                    apply_comment=True,
                )
                self.assertTrue(rfn["success"], rfn)
                self.assertEqual("decrypt_str", rfn["result"]["function"])
                self.assertTrue(rfn["result"]["comment_applied"])
                self.assertEqual("functions/0x140002000", patched[0][0])

                rtr = bridge.emu_trace_values.__wrapped__(
                    address="0x140002000",
                    watch_regs_csv="rax,rdi",
                    regs_json='{"rdi": "0x42"}',
                )
                self.assertTrue(rtr["success"], rtr)
                self.assertEqual(["rax", "rdi"], rtr["result"]["watched_registers"])
                self.assertTrue(rtr["result"]["trace"])

            # CLI + formatters + doctor
            res_cli = runner.invoke(cli, [
                "--json", "emu", "run",
                "--code-hex", "c3", "--arch", "x86_64", "--base", "0x140001000",
                "--args", '[{"out_len": 128}]',
            ])
            self.assertEqual(0, res_cli.exit_code, res_cli.output)
            self.assertEqual("0x1337", json.loads(res_cli.output)["data"]["return_value"])

            tbl = TableFormatter(use_colors=False)
            jsf = JSONFormatter()
            for kind, payload in (
                ("status", st["result"]),
                ("run", r1["result"]),
                ("function", rfn["result"]),
                ("trace_values", rtr["result"]),
            ):
                self.assertTrue(tbl.format_emu({"kind": kind, "data": payload}).strip())
                self.assertTrue(json.loads(jsf.format_emu({"kind": kind, "data": payload})))

            chk = doctor.check_emu(GhidraConfig(emu_enabled=True))
            self.assertEqual(doctor.STATUS_OK, chk.status)

            emu_tools = [name for name in bridge._tool_catalog() if name.startswith("emu_")]
            self.assertEqual(4, len(emu_tools))
            for tname in emu_tools:
                self.assertIn(tname, bridge.FORMATTERS)




class EmuAbiAndBoundingTests(unittest.TestCase):
    """Regressions for argument bounds, ABI stack slots and native step limits."""

    def test_out_len_beyond_the_bound_is_rejected_before_any_mapping(self):
        with self.assertRaises(ValueError) as ctx:
            emu_core.validate_emu_request(
                "c3", "x86_64", "0x1000",
                args='[{"out_len": 1000000000}]',
                max_steps=10, timeout_sec=1.0,
            )
        self.assertIn("argument bound", str(ctx.exception))

        with mock.patch.dict(os.environ, {"GHYDRA_EMU": "1"}, clear=False):
            blocked = bridge.emu_run.__wrapped__(
                code_hex="c3", arch="x86_64", base_addr="0x1000",
                args_json='[{"out_len": 1000000000}]', max_steps=10, timeout_sec=1.0,
            )
            self.assertFalse(blocked["success"])
            self.assertEqual("EMU_INVALID_INPUT", blocked["error"]["code"])

            too_big = bridge.emu_run.__wrapped__(
                code_hex="c3", arch="x86_64", base_addr="0x1000",
                mem_writes_json='[{"address": "0x20001000", "size": 1048576}, {"address": "0x20002000", "size": 1048576}]',
                args_json='[{"out_len": 1048576}]', max_steps=10, timeout_sec=1.0,
            )
            self.assertFalse(too_big["success"])

    def test_stack_argument_offsets_follow_the_abi(self):
        arm64 = emu_core.calling_convention_for("arm64")
        self.assertEqual(0, emu_core.stack_arg_offset(0, arm64, "arm64", 8))
        self.assertEqual(16, emu_core.stack_arg_offset(2, arm64, "arm64", 8))

        x64 = emu_core.calling_convention_for("x86_64")
        self.assertEqual(8, emu_core.stack_arg_offset(0, x64, "x86_64", 8))
        self.assertEqual(16, emu_core.stack_arg_offset(1, x64, "x86_64", 8))

        arm = emu_core.calling_convention_for("arm")
        self.assertEqual(0, emu_core.stack_arg_offset(0, arm, "arm", 4))

        import inspect

        self.assertIn("stack_arg_offset", inspect.getsource(emu_helper))
        self.assertIn("stack_arg_offset", inspect.getsource(bridge))

    def test_native_step_limit_is_reported_as_a_step_limit(self):
        class _SpinUc(_FakeUc):
            def emu_start(self, begin, until, timeout=0, count=0):
                self.stopped = False
                self.regs[2] = begin
                code_hooks = [cb for ht, cb in self.hooks if ht == 4]
                for _ in range(int(count)):
                    for cb in code_hooks:
                        cb(self, begin, 4, None)
                    if self.stopped:
                        return

        uc_mod, x86_const, _arm64_const = _make_fake_unicorn({})
        uc_mod.Uc = lambda arch, mode: _SpinUc(arch, mode, {})
        with mock.patch.dict(os.environ, {"GHYDRA_EMU": "1"}, clear=False), \
             mock.patch.dict(sys.modules, {"unicorn": uc_mod, "unicorn.x86_const": x86_const}):
            res = emu_helper.emulate_bytes(
                "ebfe", "x86_64", "0x140001000", max_steps=7, timeout_sec=1.0
            )
        self.assertEqual("step_limit", res["stop_reason"])
        self.assertGreaterEqual(res["steps"], 7)

    def test_pe_ghidra_function_uses_windows_x64_abi_and_shadow_space(self):
        win_cc = emu_core.calling_convention_for("x86_64", os_hint="windows")
        self.assertEqual(["rcx", "rdx", "r8", "r9"], win_cc["arg_regs"])
        self.assertEqual(40, emu_core.stack_arg_offset(0, win_cc, "x86_64", 8))

        uc_mod, x86_const, _arm64_const = _make_fake_unicorn({})
        created = []
        orig_uc = uc_mod.Uc

        def _capture_uc(arch, mode):
            inst = orig_uc(arch, mode)
            created.append(inst)
            return inst

        uc_mod.Uc = _capture_uc

        class _CaptureClient:
            def get(self, endpoint, params=None):
                if endpoint == "program":
                    return {
                        "success": True,
                        "result": {
                            "languageId": "x86:LE:64:default",
                            "executableFormat": "Portable Executable (PE)",
                            "compilerSpecId": "windows",
                        },
                    }
                if endpoint.startswith("functions/"):
                    return {
                        "success": True,
                        "result": {"name": "win_fn", "address": "0x140003000", "size": 32},
                    }
                if endpoint.startswith("memory/0x140003000"):
                    return {"success": True, "result": {"hexBytes": "4889c8c3"}}
                raise AssertionError(f"unexpected endpoint {endpoint}")

        with mock.patch.dict(os.environ, {"GHYDRA_EMU": "1"}, clear=False), \
             mock.patch.dict(sys.modules, {"unicorn": uc_mod, "unicorn.x86_const": x86_const}):
            emu_helper.emulate_ghidra_function(
                _CaptureClient(), "0x140003000", args=[123, 456], max_steps=10
            )
            self.assertEqual(123, created[-1].regs.get(x86_const.UC_X86_REG_RCX))
            self.assertEqual(456, created[-1].regs.get(x86_const.UC_X86_REG_RDX))

            def _fake_get(port, endpoint, params=None):
                return _CaptureClient().get(endpoint, params)

            with mock.patch.object(bridge, "_get_instance_port", return_value=8192), \
                 mock.patch.object(bridge, "safe_get", side_effect=_fake_get):
                bres = bridge.emu_function.__wrapped__(
                    address="0x140003000", args_json="[123, 456]", max_steps=10
                )
                self.assertTrue(bres["success"], bres)
                self.assertEqual(123, created[-1].regs.get(x86_const.UC_X86_REG_RCX))
                self.assertEqual(456, created[-1].regs.get(x86_const.UC_X86_REG_RDX))

                t_res = bridge.emu_trace_values.__wrapped__(address="0x140003000", max_steps=5)
                self.assertTrue(t_res["success"], t_res)
                self.assertEqual(["rax", "rcx", "rdx", "r8"], t_res["result"]["watched_registers"])

    def test_long_string_arguments_advance_heap_cursor_by_page_rounded_size(self):
        uc_mod, x86_const, _arm64_const = _make_fake_unicorn({})
        created = []
        orig_uc = uc_mod.Uc

        def _capture_uc(arch, mode):
            inst = orig_uc(arch, mode)
            created.append(inst)
            return inst

        uc_mod.Uc = _capture_uc
        first_str = "A" * 5000
        with mock.patch.dict(os.environ, {"GHYDRA_EMU": "1"}, clear=False), \
             mock.patch.dict(sys.modules, {"unicorn": uc_mod, "unicorn.x86_const": x86_const}):
            emu_helper.emulate_bytes(
                "c3", "x86_64", "0x140001000", args=[first_str, "SECOND_ARG"], max_steps=10
            )
            uc_inst = created[-1]
            self.assertEqual(emu_core.DEFAULT_HEAP_ADDR, uc_inst.regs.get(x86_const.UC_X86_REG_RDI))
            self.assertEqual(emu_core.DEFAULT_HEAP_ADDR + 0x2000, uc_inst.regs.get(x86_const.UC_X86_REG_RSI))
            self.assertEqual(
                b"A" * 904 + b"\x00",
                uc_inst.mem_read(emu_core.DEFAULT_HEAP_ADDR + 0x1000, 905),
            )
            self.assertEqual(
                b"SECOND_ARG\x00",
                uc_inst.mem_read(emu_core.DEFAULT_HEAP_ADDR + 0x2000, 11),
            )

    def test_signed_negative_stack_args_and_out_of_range_values(self):
        self.assertEqual(0xFFFFFFFF, emu_core.encode_word_arg(-1, 32))
        self.assertEqual(0xFFFFFFFFFFFFFFFF, emu_core.encode_word_arg(-1, 64))
        with self.assertRaises(ValueError):
            emu_core.encode_word_arg(-(1 << 32) - 1, 32)
        with self.assertRaises(ValueError):
            emu_core.encode_word_arg(1 << 32, 32)

        uc_mod, x86_const, _arm64_const = _make_fake_unicorn({})
        created = []
        orig_uc = uc_mod.Uc

        def _capture_uc(arch, mode):
            inst = orig_uc(arch, mode)
            created.append(inst)
            return inst

        uc_mod.Uc = _capture_uc
        stack_top = emu_core.DEFAULT_STACK_ADDR + emu_core.DEFAULT_STACK_SIZE - 0x200 - 4
        with mock.patch.dict(os.environ, {"GHYDRA_EMU": "1"}, clear=False), \
             mock.patch.dict(sys.modules, {"unicorn": uc_mod, "unicorn.x86_const": x86_const}):
            res = emu_helper.emulate_bytes(
                "c3", "x86", "0x1000", args=[-1, -2147483648], max_steps=5
            )
            self.assertEqual("returned", res["stop_reason"])
            self.assertEqual(b"\xff\xff\xff\xff", created[-1].mem_read(stack_top + 4, 4))
            self.assertEqual(b"\x00\x00\x00\x80", created[-1].mem_read(stack_top + 8, 4))

            bres = bridge.emu_run.__wrapped__(
                code_hex="c3", arch="x86", base_addr="0x1000", args_json="[-1]", max_steps=5,
            )
            self.assertTrue(bres["success"], bres)
            self.assertEqual(b"\xff\xff\xff\xff", created[-1].mem_read(stack_top + 4, 4))

            bad = bridge.emu_run.__wrapped__(
                code_hex="c3", arch="x86", base_addr="0x1000",
                args_json=f"[{1 << 32}]", max_steps=5,
            )
            self.assertFalse(bad["success"])
            self.assertEqual("EMU_INVALID_INPUT", bad["error"]["code"])

    def test_riscv_spills_arguments_past_a7_onto_stack(self):
        for rv in ("riscv32", "riscv64"):
            cc = emu_core.calling_convention_for(rv)
            self.assertTrue(cc["stack_args"], rv)
            self.assertEqual(8, len(cc["arg_regs"]), rv)
            ptr = 4 if rv == "riscv32" else 8
            self.assertEqual(0, emu_core.stack_arg_offset(0, cc, rv, ptr))
            self.assertEqual(ptr, emu_core.stack_arg_offset(1, cc, rv, ptr))

        uc_mod, x86_const, _arm64_const = _make_fake_unicorn({})
        riscv_const = SimpleNamespace(
            UC_RISCV_REG_PC=2, UC_RISCV_REG_SP=3, UC_RISCV_REG_RA=30,
            UC_RISCV_REG_A0=10, UC_RISCV_REG_A1=11, UC_RISCV_REG_A2=12, UC_RISCV_REG_A3=13,
            UC_RISCV_REG_A4=14, UC_RISCV_REG_A5=15, UC_RISCV_REG_A6=16, UC_RISCV_REG_A7=17,
        )
        created = []
        orig_uc = uc_mod.Uc

        def _capture_uc(arch, mode):
            inst = orig_uc(arch, mode)
            created.append(inst)
            return inst

        uc_mod.Uc = _capture_uc
        args = [1, 2, 3, 4, 5, 6, 7, 8, 0x99, -1]
        stack_top = emu_core.DEFAULT_STACK_ADDR + emu_core.DEFAULT_STACK_SIZE - 0x200
        with mock.patch.dict(os.environ, {"GHYDRA_EMU": "1"}, clear=False), \
             mock.patch.dict(sys.modules, {
                 "unicorn": uc_mod,
                 "unicorn.x86_const": x86_const,
                 "unicorn.riscv_const": riscv_const,
             }):
            res = emu_helper.emulate_bytes("13000000", "riscv64", "0x1000", args=args, max_steps=5)
            self.assertEqual("returned", res["stop_reason"])
            uc_inst = created[-1]
            self.assertEqual(1, uc_inst.regs[riscv_const.UC_RISCV_REG_A0])
            self.assertEqual(8, uc_inst.regs[riscv_const.UC_RISCV_REG_A7])
            self.assertEqual((0x99).to_bytes(8, "little"), uc_inst.mem_read(stack_top, 8))
            self.assertEqual(b"\xff" * 8, uc_inst.mem_read(stack_top + 8, 8))

            bres = bridge.emu_run.__wrapped__(
                code_hex="13000000", arch="riscv64", base_addr="0x1000",
                args_json=json.dumps(args), max_steps=5,
            )
            self.assertTrue(bres["success"], bres)
            self.assertEqual((0x99).to_bytes(8, "little"), created[-1].mem_read(stack_top, 8))
            self.assertEqual(b"\xff" * 8, created[-1].mem_read(stack_top + 8, 8))


if __name__ == "__main__":
    unittest.main()
