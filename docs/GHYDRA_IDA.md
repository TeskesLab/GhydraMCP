# IDA Pro Integration

GhydraMCP integrates optionally with Hex-Rays IDA Pro by acting as a local
client for [`mrexodia/ida-pro-mcp`](https://github.com/mrexodia/ida-pro-mcp)
(both the IDA GUI plugin and `idalib-mcp` headless workers). It does not embed
an IDAPython plugin or reimplement Ghidra's REST API 3000 inside IDA.

See [the formal architecture proposal](plans/2026-12-14-ida-pro-integration.md)
for the wire-protocol rationale and comparison with Kuna and x64dbg.

## Opt-In and Security Guardrails

The integration is **disabled by default**:

- Enable in `~/.ghydra/config.json` (recommended; takes precedence over env):

```json
{
  "ida": {
    "enabled": true,
    "host": "127.0.0.1",
    "port": 13337,
    "url": "",
    "allow_remote": false,
    "allow_unsafe": false
  }
}
```

- Or set environment variables (`GHYDRA_IDA=1`, optional `GHYDRA_IDA_HOST`,
  `GHYDRA_IDA_PORT`, `GHYDRA_IDA_URL`).

Security boundaries enforced on every request:

1. **Loopback by default (`IDA_REMOTE_REFUSED`)** — non-loopback hosts are
   refused unless `allow_remote` is explicitly enabled.
2. **Safe extension default (`IDA_UNSAFE_REFUSED`)** — `?ext=unsafe` tools
   (`py_eval`, `py_exec_file`, debugger controls) stay blocked unless
   `allow_unsafe` is explicitly enabled.
3. **MD5 / image-base correlation (`IDA_NOT_SAME_BINARY`)** — cross-tool
   operations (`correlate`, `sync`, `report --with-ida`) verify MD5 digest (with
   normalized path fallback) before computing `rva = addr - base`.
4. **Read-only-only retry (`IDA_UNCERTAIN`)** — connection resets are retried
   only on read-only tools (`decompile`, `disasm`, `survey_binary`, etc.), never
   on mutating calls.

## CLI Workflow

```bash
ghydra doctor
ghydra ida instances
ghydra ida status
ghydra ida survey
ghydra ida functions --offset 0 --count 50
ghydra ida decompile main
ghydra ida disasm main --max-instructions 100
ghydra ida xrefs main --direction both
ghydra ida strings --pattern "password"
ghydra ida correlate --ida-addr 0x140001000
ghydra ida sync --direction ghidra-to-ida --with-signatures
ghydra ida sync --direction ghidra-to-ida --with-signatures --apply
ghydra ida export
ghydra ida exports
ghydra ida export-read <digest-or-dir> main --artifact c
ghydra report build sample.exe --with-ida
ghydra mcp-config --groups core,functions,ida --with-ida
```

When Hex-Rays output or JSON payloads exceed `ida-pro-mcp`'s 50,000-character
cap (`_meta.ida_mcp.output_truncated`), pass `--full` to fetch the complete blob
from `/output/<uuid>.json`.

For offline batch workflows (`~/.ghydra/ida/<digest>/`), `ghydra ida export` writes
`index.jsonl`, per-function `.c` and `.asm` files, `README.md`, and `.ghydra.json`,
batching live `export_funcs` calls in chunks when talking to `ida-pro-mcp` (with
automatic per-function fallback) and reusing existing complete exports
automatically unless `--force` is passed. You can also pass `--backend idalib
--idb <path> --output <dir>` (pointing `GHYDRA_IDA_PYTHON` at an environment with
`idapro` installed when needed; `ghydra doctor` reports `idalib` readiness even
when no live server is running). On IDA 9.5+, the `idalib` worker configures a
per-function Hex-Rays timeout via `ida_hexrays.set_decompiler_timeout` (default
`30000` ms, overridable via `GHYDRA_IDA_DECOMPILE_TIMEOUT_MS`), and instance
discovery honors multi-entry `IDAUSR` paths (first non-empty entry) when
`GHYDRA_IDA_INSTANCES_DIR` is unset.

Export directories are ownership-protected: re-exporting removes only artifacts
listed by the previous `index.jsonl`, files written by the current attempt, and
the bundle's own sidecars — never unrelated files. Pointing `--output` at a
directory that never held an export and already contains `.c`/`.asm` files or a
`README.md` is refused with `IDA_ERROR` unless `--force` is passed; with
`--force` the export proceeds alongside those files, new artifact names avoid
every existing filename, and an unowned user `README.md` is preserved as
`README.md.user` before the bundle publishes its own — so user documents and
sources are never deleted or overwritten.

Additional composite tools from `ida-pro-mcp` (such as `analyze_function` or
`trace_data_flow`) are directly callable via `ghydra ida call`:

```bash
ghydra ida call analyze_function --arg addr=main --arg include_asm=false
ghydra ida call trace_data_flow --arg addr=0x140001010 --arg max_depth=3
```

## Optional MCP Tool Group

The bridge exposes an opt-in `"ida"` group in `GHYDRA_TOOL_GROUPS` (never
loaded inside `"core"` unless selected or dynamically loaded with
`tools_load_group("ida")`): `ida_instances`, `ida_status`, `ida_survey`,
`ida_functions`, `ida_decompile`, `ida_disasm`, `ida_xrefs`, `ida_strings`,
`ida_correlate`, `ida_sync`, `ida_call`, `ida_export_start` (supporting both
`backend="mcp"` and `backend="idalib"`), `ida_export_status`, and
`ida_export_read`, along with `ida://exports` and `ida://export/{digest}/...`
MCP resources.

## Machine Error Codes

Every CLI and MCP failure carries one of the typed codes indexed in
[GHYDRA_ERRORS.md](GHYDRA_ERRORS.md):

- `IDA_DISABLED` — integration not opted in.
- `IDA_MISSING` — no running `ida-pro-mcp` instance answered.
- `IDA_AMBIGUOUS_INSTANCE` — multiple open IDA instances without `--ida-port`.
- `IDA_BUSY` — IDA main-thread pump occupied by another long tool call.
- `IDA_NO_HEXRAYS` — Hex-Rays decompiler unavailable for target architecture.
- `IDA_IDB_LOCKED` — database locked by another IDA instance.
- `IDA_NOT_SAME_BINARY` — active Ghidra binary differs by MD5/path.
- `IDA_NOT_FOUND` — function, address, or export target missing.
- `IDA_TRUNCATED` — overflow download failed or declined.
- `IDA_REMOTE_REFUSED` / `IDA_UNSAFE_REFUSED` — guardrail blocked host or tool.
- `IDA_TIMEOUT` / `IDA_UNCERTAIN` — timeout or post-delivery reset on mutation.
