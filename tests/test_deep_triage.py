"""Tests for deep binary triage (LIEF/headers, capa, FLOSS, and unblob/binwalk extraction)."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The repository copy must win over an installed one: the suite asserts on
# the bridge that ships with this checkout, not on a stale site-packages copy.
while _ROOT in sys.path:
    sys.path.remove(_ROOT)
sys.path.insert(0, _ROOT)

from click.testing import CliRunner

import bridge_mcp_hydra as bridge
from ghydra import deep_triage, doctor
from ghydra.cli.main import cli
from ghydra.core import deep_triage as core_triage
from ghydra.formatters.json_formatter import JSONFormatter
from ghydra.formatters.table_formatter import TableFormatter


def _make_minimal_elf64(entry: int = 0x401000) -> bytes:
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQ", buf, 16, 2, 62, 1, entry, 64, 0)  # ET_EXEC, EM_X86_64
    return bytes(buf)


def _make_minimal_pe64(image_base: int = 0x140000000, entry_rva: int = 0x1000) -> bytes:
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    coff = 0x84
    opt = coff + 20
    opt_size = 0xF0
    struct.pack_into("<HHIIIHH", buf, coff, 0x8664, 1, 0, 0, 0, opt_size, 0x22)
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt + 16, entry_rva)
    struct.pack_into("<Q", buf, opt + 24, image_base)
    struct.pack_into("<H", buf, opt + 70, 0x0140)  # NX + ASLR
    sec = opt + opt_size
    buf[sec : sec + 5] = b".text"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x200, 0x1000, 0x200, 0x180, 0, 0, 0, 0, 0x60000020)
    return bytes(buf)


class TestDeepTriageCore(unittest.TestCase):
    def test_safe_relative_entry_validation(self) -> None:
        self.assertTrue(core_triage.is_safe_relative_entry("bin/busybox"))
        self.assertTrue(core_triage.is_safe_relative_entry("etc/init.d/rcS"))
        self.assertFalse(core_triage.is_safe_relative_entry(""))
        self.assertFalse(core_triage.is_safe_relative_entry("/etc/passwd"))
        self.assertFalse(core_triage.is_safe_relative_entry("..\\evil"))
        self.assertFalse(core_triage.is_safe_relative_entry("sub/../escape"))
        self.assertFalse(core_triage.is_safe_relative_entry("C:\\Windows\\System32"))
        self.assertFalse(core_triage.is_safe_relative_entry("bad\x00name"))

    def test_parse_basic_elf_and_pe_headers(self) -> None:
        elf = core_triage.parse_basic_binary_header(_make_minimal_elf64(0x401234), file_size=512)
        self.assertEqual("elf", elf["format"])
        self.assertEqual("x86_64", elf["arch"])
        self.assertEqual(64, elf["bits"])
        self.assertEqual("0x401234", elf["entry_point"])

        pe = core_triage.parse_basic_binary_header(_make_minimal_pe64(), file_size=512)
        self.assertEqual("pe", pe["format"])
        self.assertEqual("x86_64", pe["arch"])
        self.assertEqual(64, pe["bits"])
        self.assertEqual("0x140001000", pe["entry_point"])
        self.assertTrue(pe["mitigations"]["nx"])
        self.assertTrue(pe["mitigations"]["aslr"])
        self.assertEqual(".text", pe["sections"][0]["name"])

    def test_normalize_capa_and_floss_reports(self) -> None:
        capa_raw = {
            "meta": {"sample": {"md5": "abc", "sha256": "def"}},
            "rules": {
                "encrypt data using RC4": {
                    "meta": {
                        "name": "encrypt data using RC4",
                        "namespace": "data-manipulation/encryption/rc4",
                        "attack": [{"id": "T1027", "tactic": "Defense Evasion", "technique": "Obfuscated Files"}],
                        "mbc": [{"objective": "Cryptography", "behavior": "Encrypt Data", "method": "RC4"}],
                    },
                    "matches": [[{"value": 0x401500}, {}]],
                }
            },
        }
        capa_norm = core_triage.normalize_capa_report(capa_raw)
        self.assertEqual(1, capa_norm["rules_total"])
        self.assertEqual(1, capa_norm["attck_tactics"]["Defense Evasion"])
        self.assertEqual(["0x401500"], capa_norm["capabilities"][0]["addresses"])

        floss_raw = {
            "strings": {
                "decoded_strings": [{"string": "https://c2.example/gate", "address": 0x402000}],
                "stack_strings": [{"string": "kernel32.dll", "function": 0x401100}],
                "tight_strings": [{"string": "VirtualAlloc"}],
                "static_strings": [{"string": "MZ"}],
            }
        }
        floss_norm = core_triage.normalize_floss_report(floss_raw, max_strings=3)
        self.assertEqual(4, floss_norm["total"])
        self.assertEqual(3, floss_norm["returned"])
        self.assertEqual("https://c2.example/gate", floss_norm["decoded"][0]["string"])

    def test_classify_extracted_tree_filters_unsafe_and_symlinks(self) -> None:
        tree = core_triage.classify_extracted_tree(
            [
                {"path": "bin/httpd", "size": 100, "head": _make_minimal_elf64()},
                {"path": "sbin/dropbear", "size": 64, "is_symlink": True},
                {"path": "../escape", "size": 12, "head": b"AAAA"},
                {"path": "etc/config", "size": 20, "head": b"key=val"},
            ]
        )
        self.assertEqual(2, tree["total_files"])
        self.assertEqual(["sbin/dropbear"], tree["symlinks_skipped"])
        self.assertEqual(["../escape"], tree["unsafe_entries"])
        self.assertEqual(1, len(tree["executables"]))
        self.assertEqual("bin/httpd", tree["executables"][0]["path"])


class TestDeepTriageDriverAndBridge(unittest.TestCase):
    def test_inspect_layout_builtin_and_lief_mock(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
            tf.write(_make_minimal_pe64())
            path = tf.name
        try:
            with mock.patch("importlib.util.find_spec", return_value=None):
                res = deep_triage.inspect_layout(path)
            self.assertEqual("builtin", res["backend"])
            self.assertEqual("pe", res["format"])
            self.assertEqual("0x140001000", res["entry_point"])

            fake_sec = types.SimpleNamespace(name=".text", virtual_address=0x1000, virtual_size=512, size=512, entropy=6.1)
            fake_bin = types.SimpleNamespace(
                format="FORMATS.PE",
                header=types.SimpleNamespace(is_64=True, machine_type="MACHINE_TYPES.AMD64"),
                entrypoint=0x140001000,
                imagebase=0x140000000,
                sections=[fake_sec],
                libraries=["KERNEL32.dll"],
                has_nx=True,
                is_pie=True,
                has_signatures=False,
                imported_functions=["CreateFileW", "ReadFile"],
                exported_functions=[],
                overlay=b"tail",
            )
            fake_lief = types.SimpleNamespace(__version__="0.15.1", parse=lambda p: fake_bin)
            with mock.patch("importlib.util.find_spec", return_value=object()), mock.patch(
                "importlib.import_module", return_value=fake_lief
            ):
                lief_res = deep_triage.inspect_layout(path)
            self.assertEqual("lief", lief_res["backend"])
            self.assertEqual(2, lief_res["imports_count"])
            self.assertEqual(["KERNEL32.dll"], lief_res["libraries"])
            self.assertEqual({"size": 4}, lief_res["overlay"])
        finally:
            os.unlink(path)

    def test_scan_capa_and_floss_mocked(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tf:
            tf.write(_make_minimal_pe64())
            path = tf.name
        try:
            capa_proc = types.SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"rules": {"create process": {"meta": {"namespace": "host-interaction/process"}, "matches": []}}}),
                stderr="",
            )
            with mock.patch("shutil.which", return_value="/usr/bin/capa"), mock.patch(
                "subprocess.run", return_value=capa_proc
            ):
                res = deep_triage.scan_capa(path)
            self.assertEqual(1, res["rules_total"])
            self.assertEqual("create process", res["capabilities"][0]["name"])

            with mock.patch("shutil.which", return_value="/usr/bin/capa"), mock.patch(
                "subprocess.run", side_effect=subprocess.TimeoutExpired("capa", 5.0)
            ):
                with self.assertRaises(deep_triage.DeepTriageError) as ctx:
                    deep_triage.scan_capa(path, timeout_sec=5.0)
            self.assertEqual(deep_triage.TRIAGE_TIMEOUT, ctx.exception.code)

            floss_proc = types.SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"strings": {"decoded_strings": [{"string": "secret-token", "address": 4096}]}}),
                stderr="",
            )
            with mock.patch("shutil.which", return_value="/usr/bin/floss"), mock.patch(
                "subprocess.run", return_value=floss_proc
            ):
                fres = deep_triage.scan_floss(path)
            self.assertEqual(1, fres["counts"]["decoded"])
            self.assertEqual("secret-token", fres["decoded"][0]["string"])
        finally:
            os.unlink(path)

    def test_extract_artifact_skips_escaping_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifact = os.path.join(tmp, "firmware.bin")
            out_dir = os.path.join(tmp, "out")
            with open(artifact, "wb") as fh:
                fh.write(b"hsqs" + b"\x00" * 64)

            def fake_run(cmd, **_kwargs):
                os.makedirs(os.path.join(out_dir, "bin"), exist_ok=True)
                with open(os.path.join(out_dir, "bin", "init"), "wb") as bf:
                    bf.write(_make_minimal_elf64())
                try:
                    os.symlink("/etc/passwd", os.path.join(out_dir, "escape_link"))
                except OSError:
                    pass
                return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

            with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/unblob" if name == "unblob" else None), mock.patch(
                "subprocess.run", side_effect=fake_run
            ):
                res = deep_triage.extract_artifact(artifact, output_dir=out_dir)

            self.assertEqual("unblob", res["backend"])
            self.assertEqual(1, res["total_files"])
            self.assertEqual("bin/init", res["executables"][0]["path"])
            if os.path.islink(os.path.join(out_dir, "escape_link")):
                self.assertIn("escape_link", res["symlinks_skipped"])

    def test_mcp_tools_cli_and_formatters(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as tf:
            tf.write(_make_minimal_elf64())
            path = tf.name
        try:
            for name in ("triage_status", "triage_layout", "triage_capa", "triage_floss", "triage_extract"):
                self.assertIn(name, bridge.FORMATTERS)
            self.assertIn("triage", bridge._TOOL_GROUPS)

            status_out = bridge.triage_status()
            self.assertIn("Deep Triage Backends:", status_out)

            with mock.patch("importlib.util.find_spec", return_value=None):
                layout_out = bridge.triage_layout(path)
            self.assertIn("Layout (builtin): elf x86_64 64-bit", layout_out)

            runner = CliRunner()
            res_cli = runner.invoke(cli, ["--json", "triage", "layout", path])
            self.assertEqual(0, res_cli.exit_code, res_cli.output)
            parsed = json.loads(res_cli.output)
            self.assertEqual("layout", parsed["kind"])
            self.assertEqual("elf", parsed["data"]["format"])

            jfmt = JSONFormatter()
            tfmt = TableFormatter()
            payload = {"kind": "status", "data": deep_triage.check_backends()}
            self.assertIn("builtin_header_parser", jfmt.format_triage(payload))
            self.assertIn("Deep Triage Backends:", tfmt.format_triage(payload))
            chk = doctor.check_deep_triage()
            self.assertEqual("deep_triage", chk.name)
            self.assertEqual(doctor.STATUS_OK, chk.status)
        finally:
            os.unlink(path)




class DeepTriageHardeningTests(unittest.TestCase):
    """Regressions for LIEF endianness, subprocess decoding and extraction isolation."""

    def test_lief_layout_reports_big_endian_for_a_big_endian_elf(self):
        buf = bytearray(64)
        buf[0:4] = b"\x7fELF"
        buf[4] = 2
        buf[5] = 2  # ELFDATA2MSB
        struct.pack_into(">HHIQQQ", buf, 16, 2, 8, 1, 0x400000, 64, 0)
        with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as tf:
            tf.write(bytes(buf))
            path = tf.name
        try:
            fake_bin = types.SimpleNamespace(
                format="FORMATS.ELF",
                header=types.SimpleNamespace(is_64=True, machine_type="ARCH.MIPS"),
                entrypoint=0x400000,
                imagebase=0x400000,
                sections=[],
                libraries=[],
                imported_functions=[],
                exported_functions=[],
            )
            fake_lief = types.SimpleNamespace(__version__="0.15.1", parse=lambda p: fake_bin)
            with mock.patch("importlib.util.find_spec", return_value=object()), mock.patch(
                "importlib.import_module", return_value=fake_lief
            ):
                res = deep_triage.inspect_layout(path)
            self.assertEqual("lief", res["backend"])
            self.assertEqual("big", res["endian"])
        finally:
            os.unlink(path)

    def test_subprocesses_decode_utf8_explicitly(self):
        recorded = []

        def fake_run(_args, **kwargs):
            recorded.append(kwargs)
            return types.SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"rules": {}, "strings": {}}),
                stderr="",
            )

        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tf:
            tf.write(_make_minimal_pe64())
            path = tf.name
        try:
            with mock.patch("shutil.which", return_value="/usr/bin/capa"), mock.patch(
                "subprocess.run", side_effect=fake_run
            ):
                deep_triage.scan_capa(path)
            self.assertTrue(recorded)
            self.assertEqual("utf-8", recorded[0].get("encoding"))
            self.assertEqual("replace", recorded[0].get("errors"))
        finally:
            os.unlink(path)

    def test_extraction_directory_is_per_run_and_stale_files_never_mask_a_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = os.path.join(tmp, "firmware.bin")
            with open(artifact, "wb") as fh:
                fh.write(b"hsqs" + b"\x00" * 64)

            unblob_only = mock.patch(
                "shutil.which",
                side_effect=lambda name: "/usr/bin/unblob" if name == "unblob" else None,
            )
            with unblob_only, mock.patch(
                "subprocess.run",
                return_value=types.SimpleNamespace(returncode=0, stdout="", stderr=""),
            ):
                res = deep_triage.extract_artifact(artifact)
            self.assertTrue(os.path.isdir(res["output_dir"]))
            self.assertIn("ghydra-extract-", os.path.basename(res["output_dir"]))

            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir)
            with open(os.path.join(out_dir, "stale.bin"), "wb") as fh:
                fh.write(b"stale")
            with unblob_only, mock.patch(
                "subprocess.run",
                return_value=types.SimpleNamespace(returncode=1, stdout="", stderr="boom"),
            ):
                with self.assertRaises(deep_triage.DeepTriageError) as ctx:
                    deep_triage.extract_artifact(artifact, output_dir=out_dir)
            self.assertEqual(deep_triage.TRIAGE_ERROR, ctx.exception.code)




class BridgeExtractionIsolationTests(unittest.TestCase):
    """The bridge ships as one file, so its copy of the driver is read as text."""

    def _repo_file(self, relative: str) -> str:
        with open(os.path.join(_ROOT, relative), encoding="utf-8") as handle:
            return handle.read()

    def test_bridge_extraction_mirrors_the_isolated_run(self):
        source = self._repo_file("bridge_mcp_hydra.py")
        self.assertIn("_triage_snapshot_files", source)
        self.assertIn('tempfile.mkdtemp(prefix=f"ghydra-extract-', source)
        self.assertNotIn("and not os.listdir(dest):", source)
        self.assertIn("produced = _triage_snapshot_files(dest) - before", source)

    def test_bridge_triage_subprocesses_decode_utf8(self):
        source = self._repo_file("bridge_mcp_hydra.py")
        self.assertGreaterEqual(
            source.count(
                'capture_output=True, text=True, encoding="utf-8", errors="replace"'
            ),
            3,
        )

    def test_bridge_lief_layout_derives_endianness(self):
        source = self._repo_file("bridge_mcp_hydra.py")
        self.assertIn("_triage_lief_endianness(binary_path)", source)
        self.assertNotIn('"endian": "little",', source)

    def test_fifo_or_non_regular_entry_is_skipped_without_opening(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable on this platform")
        with tempfile.TemporaryDirectory() as tmp:
            artifact = os.path.join(tmp, "firmware.bin")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir)
            with open(artifact, "wb") as fh:
                fh.write(b"hsqs" + b"\x00" * 64)

            def fake_run(cmd, **_kwargs):
                os.mkfifo(os.path.join(out_dir, "pipe.fifo"))
                with open(os.path.join(out_dir, "real.elf"), "wb") as ef:
                    ef.write(_make_minimal_elf64())
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/unblob" if name == "unblob" else None), mock.patch(
                "subprocess.run", side_effect=fake_run
            ):
                res = deep_triage.extract_artifact(artifact, output_dir=out_dir)

            self.assertEqual(1, res["total_files"])
            self.assertEqual("real.elf", res["executables"][0]["path"])
            self.assertTrue(any("pipe.fifo" in item for item in res["unsafe_entries"]))

        source = self._repo_file("bridge_mcp_hydra.py")
        self.assertIn("stat.S_ISREG(st.st_mode)", source)

    def test_lief_bitness_reads_real_elf_and_pe_headers_without_is_64(self):
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
            tf.write(_make_minimal_elf64())
            elf_path = tf.name
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tf:
            tf.write(_make_minimal_pe64())
            pe_path = tf.name
        try:
            elf_bin = types.SimpleNamespace(
                format="FORMATS.ELF",
                header=types.SimpleNamespace(identity_class="CLASS.ELF64", machine_type="ARCH.X86_64"),
                entrypoint=0x401000,
                imagebase=0,
                sections=[],
                libraries=[],
                has_nx=True,
                is_pie=False,
                imported_functions=[],
                exported_functions=[],
                overlay=None,
            )
            pe_bin = types.SimpleNamespace(
                format="FORMATS.PE",
                header=types.SimpleNamespace(machine_type="MACHINE_TYPES.AMD64"),
                optional_header=types.SimpleNamespace(magic="PE_TYPE.PE32_PLUS"),
                entrypoint=0x140001000,
                imagebase=0x140000000,
                sections=[],
                libraries=[],
                has_nx=True,
                is_pie=True,
                imported_functions=[],
                exported_functions=[],
                overlay=None,
            )
            fake_lief = types.SimpleNamespace(
                __version__="0.15.1",
                parse=lambda p: elf_bin if p == elf_path else pe_bin,
            )
            with mock.patch("importlib.util.find_spec", return_value=object()), mock.patch(
                "importlib.import_module", return_value=fake_lief
            ):
                r_elf = deep_triage.inspect_layout(elf_path)
                r_pe = deep_triage.inspect_layout(pe_path)
                b_elf = bridge.triage_layout.__wrapped__(elf_path)
                b_pe = bridge.triage_layout.__wrapped__(pe_path)

            self.assertEqual(64, r_elf["bits"])
            self.assertEqual(64, r_pe["bits"])
            self.assertEqual(64, b_elf["result"]["bits"])
            self.assertEqual(64, b_pe["result"]["bits"])
        finally:
            os.unlink(elf_path)
            os.unlink(pe_path)

    def test_missing_parent_package_in_find_spec_yields_tool_missing(self):
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tf:
            tf.write(_make_minimal_pe64())
            path = tf.name
        try:
            def raising_find_spec(name):
                if "." in name:
                    raise ModuleNotFoundError(f"No module named {name.split('.')[0]!r}")
                return None

            with mock.patch("shutil.which", return_value=None), mock.patch(
                "importlib.util.find_spec", side_effect=raising_find_spec
            ):
                with self.assertRaises(deep_triage.DeepTriageError) as ctx:
                    deep_triage.scan_capa(path)
                self.assertEqual(deep_triage.TRIAGE_TOOL_MISSING, ctx.exception.code)
                res_b = bridge.triage_capa.__wrapped__(path)
                self.assertFalse(res_b["success"])
                self.assertEqual("TRIAGE_TOOL_MISSING", res_b["code"])
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
