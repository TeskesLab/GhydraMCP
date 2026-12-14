# Integrating IDA Pro into GhydraMCP

**Status:** Phases 1–3 implemented (CLI + `ida sync` + `report --with-ida` + `ida` MCP group + persistent disk exports, `idalib` backend, and `ida://export/*` resources) — written 2026-12-14 against GhydraMCP `main` (`585164e`, API 3000) and [`mrexodia/ida-pro-mcp`](https://github.com/mrexodia/ida-pro-mcp) (`127f4da`, v2.0.0).

## 1. Verdict, Goals, and Non-Goals

### Verdict
Do **not** embed an IDA Pro plugin in this repository and do **not** emulate Ghidra's REST API 3000 inside IDA. Instead, integrate IDA Pro as an **opt-in local client** (`ghydra/ida.py`) that drives an external [`mrexodia/ida-pro-mcp`](https://github.com/mrexodia/ida-pro-mcp) HTTP JSON-RPC server (covering both the IDA GUI plugin and `idalib-mcp` headless workers) using the same integration boundary as [`ghydra/x64dbg.py`](../../ghydra/x64dbg.py) and [`ghydra/kuna.py`](../../ghydra/kuna.py).

This unlocks three high-value workflows where Ghidra + IDA together beat either tool alone:
1. **Second-opinion decompilation:** Hex-Rays alongside Ghidra and Kuna on the same function/address, including inside [`ghydra/report.py`](../../ghydra/report.py).
2. **Legacy `.i64`/`.idb` leverage:** querying FLIRT/Lumina-resolved names, types, and comments and syncing verified annotations with Ghidra via explicit `--dry-run` / `--apply`.
3. **Cross-tool correlation:** tying IDA static addresses to Ghidra and x64dbg via RVA + MD5/path identity using [`ghydra/target.py`](../../ghydra/target.py).

### Non-Goals
- **No custom IDA plugin in GhydraMCP:** aligns with [`README.md`](../../README.md) (*"independent projects driven by the optional integrations, not reimplementations"*).
- **No REST API 3000 emulation:** Ghidra-specific concepts (`P-Code`, `BSim`, `DomainFile`, `HATEOAS`, `GhidraScript`) do not map 1:1 to IDAPython.
- **No `?ext=unsafe` by default:** arbitrary `py_eval` / `py_exec_file` and debugger controls stay disabled unless explicitly opted into.
- **No shared/remote multi-user IDA workers:** Hex-Rays standard licenses restrict `idalib` / `ida-domain` automation to local single-analyst workflows; remote or team pipelines require Hex-Rays OEM/Headless licensing.
- **No Java plugin changes:** `API_VERSION` remains `3000`.

---

## 2. Architecture Options Considered

| Option | Mechanism | Pros | Cons | Decision |
| --- | --- | --- | --- | --- |
| **A. Custom IDA plugin emulating API 3000** | Expose `/functions`, `/memory`, `/program` from an IDAPython plugin | Reuses existing CLI/bridge routes unchanged | Leaky abstraction (`P-Code`, `BSim`, `DomainFile`), high IDA 8.x/9.x maintenance, duplicates `ida-pro-mcp` | **Reject** |
| **B. Client for external `ida-pro-mcp`** | `ghydra/ida.py` discovers instances and speaks JSON-RPC over `POST /mcp` | Zero IDA plugin code to maintain; supports **both** IDA GUI and `idalib-mcp` workers; clean offline HTTP fake tests | Requires user-installed `ida-pro-mcp` | **Adopt (Phase 1)** |
| **C. Direct `idalib` / `ida-domain` worker** | Spawn per-binary Python subprocess (`idapro`) from GhydraMCP | No `ida-pro-mcp` dependency; enables persistent disk exports | Must reimplement `MainThreadPump` (no Qt event loop in `idalib`) and `idalib_supervisor`; IDB lock conflicts with GUI | **Optional Phase 3** |
| **D. Hybrid behind one driver contract** | `ghydra/ida.py` shares one CLI/error/address model across `mcp` and optional `idalib` backends | Uniform UX across live GUI and offline batch exports | Extra backend surface to test | **Target end-state if Phase 3 is justified** |

---

## 3. Wire Protocol & Instance Discovery

Inspected directly in `mrexodia/ida-pro-mcp` (`127f4da`):

### 3.1 Stateless HTTP JSON-RPC (`POST /mcp`)
- The IDA plugin (`ida_mcp.py`, `MCP.DEFAULT_HOST = "127.0.0.1"`, `MCP.DEFAULT_PORT = 13337`, port walk-up `+100`) and `idalib_server.py` both host `zeromcp.McpServer`.
- In `zeromcp/mcp.py`, `require_streamable_http_session` defaults to `False`. Consequently, `POST http://127.0.0.1:<port>/mcp` accepts stateless JSON-RPC 2.0 requests (`tools/list`, `tools/call`, `resources/list`, `resources/read`) with `Content-Type: application/json` and returns JSON with `Content-Length`—the exact transport ergonomics already proven by [`ghydra/x64dbg.py`](../../ghydra/x64dbg.py).

### 3.2 Multi-Instance Discovery
`ida_mcp/discovery.py` writes atomic `instance_<port>.json` files containing `{host, port, pid, binary, idb_path, started_at, backend}` (`"gui"` or `"worker"`):
- **Windows:** `%APPDATA%\Hex-Rays\IDA Pro\mcp\instances\instance_<port>.json`
- **Linux / macOS:** `~/.idapro/mcp/instances/instance_<port>.json`

`ghydra/ida.py` will reuse this discovery directory:
1. Parse `instance_*.json` files, normalizing wildcard bind hosts (`0.0.0.0` / `::`) to loopback (`127.0.0.1` / `::1`) per `discovery._connectable_host`.
2. Verify PID liveness and probe TCP connectivity, then call `server_health` + `ida://idb/metadata`.
3. **Improved instance selection:** whereas `ida_pro_mcp/server.py` falls back to `instances[0]` when multiple IDAs are open, GhydraMCP will match against the active Ghidra program's MD5 or normalized input path, failing with an explicit ambiguity error (`IDA_AMBIGUOUS_INSTANCE`) unless `--ida-port` or `--ida-url` is provided.

### 3.3 Opt-In and Local Security Boundaries
Unlike `x64dbg-mcp-server`, `ida-pro-mcp`'s `/mcp` endpoint relies on loopback binding and `Host`/`Origin` validation (`cors_localhost`) without a Bearer token. Therefore:
- **Opt-in only:** disabled by default; enabled via `"ida": {"enabled": true, ...}` in `~/.ghydra/config.json` or `GHYDRA_IDA=1` (config file wins over environment, matching [`ghydra/kuna.py`](../../ghydra/kuna.py) and [`ghydra/x64dbg.py`](../../ghydra/x64dbg.py)).
- **Loopback enforcement:** refuse non-loopback `url` targets unless explicitly allowed (`allow_remote: true`).
- **Safe-by-default URL:** never append `?ext=unsafe` (`py_eval`, `py_exec_file`, `diff_before_after`, debugger tools) unless explicitly configured by the operator.

---

## 4. Target Identity & Address Correlation

IDA supports arbitrary rebasing (`rebase_program`) and Ghidra programs can also be loaded at a different base address. `ghydra/ida.py` never correlates raw addresses without verifying identity first:

1. **Probe `server_health`:** returns `{status, uptime_sec, idb_path, module, input_path, imagebase, auto_analysis_ready, hexrays_ready}`—and returns `{"status": "busy", "busy_tool": ..., "busy_sec": ..., "queued_calls": ...}` without blocking on IDA's main thread when another tool is executing.
2. **Read `resources/read` (`uri="ida://idb/metadata"`):** returns `{path, module, base, size, md5, sha256, crc32, filesize}` (`api_resources.py`).
3. **Correlate via RVA + MD5/Path:**
   - Primary identity check: compare input binary `md5` (or `sha256` if available) against Ghidra `GET /program` metadata; fallback to normalized path via `ghydra.target.normalize_path` when hashes are unavailable.
   - Mismatch refuses immediately with `IDA_NOT_SAME_BINARY`.
   - Address conversion:
     ```text
     rva         = ida_ea - ida_image_base
     ghidra_addr = ghidra_image_base + rva
     ```

---

## 5. Error Taxonomy, Retry Safety, and Output Truncation

### 5.1 Three-Channel Error Detection
`ida-pro-mcp` surfaces failures across three distinct shapes that `ghydra/ida.py` must normalize into `IDAError(message, code=...)`:
1. JSON-RPC error object: `{"error": {"code": -32000, "message": "..."}}` (raised by `@idasync` / `IDAError` / `McpToolError`).
2. MCP tool-level error flag: `result.get("isError") is True`.
3. Business error inside structured content (`isError: false`): e.g., `decompile` returning `{"addr": ..., "code": null, "error": "..."}`.

### 5.2 Typed Error Codes (Contract Rule 3)
Following [`contract/README.md`](../../contract/README.md):
- `IDA_DISABLED` — integration not opted in.
- `IDA_MISSING` — no reachable `ida-pro-mcp` instance / port closed.
- `IDA_BUSY` — `server_health` reports main-thread pump occupied (`busy_tool`, `busy_sec`).
- `IDA_NO_HEXRAYS` — `hexrays_ready` is false or decompiler add-on unavailable for target architecture.
- `IDA_IDB_LOCKED` — `.i64`/`.idb` locked by another IDA instance.
- `IDA_NOT_SAME_BINARY` — MD5 or normalized binary path differs from the active Ghidra program.
- `IDA_NOT_FOUND` — requested function/address/entity absent.
- `IDA_AMBIGUOUS_INSTANCE` — multiple matching/open IDA instances without `--ida-port`.
- `IDA_TRUNCATED` — response exceeded 50,000 chars and download fallback failed or was declined.
- `IDA_UNSAFE_REFUSED` — `?ext=unsafe` tool requested without opt-in.
- `IDA_TIMEOUT` / `IDA_UNCERTAIN` — transport timeout or post-delivery connection reset on a mutating call.

### 5.3 Retry Policy & Output Cap Handling
- **Read-only retry only:** mirror [`ghydra/x64dbg.py`](../../ghydra/x64dbg.py) (`CONNECT_ATTEMPTS`, `DELIVERED_ATTEMPTS`)—retry resets/timeouts only for read-only calls (`server_health`, `survey_binary`, `decompile`, `disasm`, `lookup_funcs`, `entity_query`, `xrefs_to`, `resources/read`). Never retry mutating calls (`rename`, `set_comments`, `patch`, `declare_type`, etc.) once transmitted; return `IDA_UNCERTAIN`.
- **50k output cap (`rpc.py`):** detect `_meta.ida_mcp.output_truncated`; expose `truncated=True` + `download_url` (`GET /output/<uuid>.json`) so callers never mistake a truncated preview for complete results.

---

## 6. User & Agent Surfaces

### 6.1 Module Placement
- `ghydra/ida.py` — config precedence, discovery, HTTP JSON-RPC `Client`, error mapping, RVA/MD5 correlation.
- `ghydra/core/ida_sync.py` (optional pure diff/mapping logic) — synced to `bridge_mcp_hydra.py` via `scripts/gen_core.py` if MCP tools are added.
- `ghydra/cli/ida.py` + methods on `BaseFormatter`, `JSONFormatter`, `TableFormatter` in `ghydra/formatters/`.
- Diagnostics in [`ghydra/doctor.py`](../../ghydra/doctor.py) and side-by-side comparison (`--with-ida`) in [`ghydra/report.py`](../../ghydra/report.py).

### 6.2 CLI Surface (`ghydra ida ...`)
Aligned with [`README.md`](../../README.md)'s CLI-first guidance:
- `ghydra ida instances` — list discovered GUI and `idalib` worker instances (`port`, `binary`, `backend`, `pid`).
- `ghydra ida status` — `server_health` + `ida://idb/metadata` + Ghidra correlation status.
- `ghydra ida survey` — invokes `survey_binary` (triage summary, categorized imports, stats).
- `ghydra ida functions` / `xrefs` / `strings` — paginated queries (`entity_query`, `lookup_funcs`, `xrefs_to`).
- `ghydra ida decompile <target>` / `disasm <target>` — Hex-Rays pseudocode (`decompile`) and disassembly (`disasm`).
- `ghydra ida sync [--direction ghidra-to-ida|ida-to-ghidra] [--dry-run|--apply]` — diffs/applies function names, prototypes, and comments across MD5-verified targets using `ida-pro-mcp`'s batch `rename` (`dry_run` supported natively) and `set_comments`. Default is `--dry-run`.
- `ghydra ida call <tool> [--arg k=v | --json-args ...]` — escape hatch to any safe `ida-pro-mcp` tool.

### 6.3 Optional MCP Surface (`ida` tool group)
Only if agent-side MCP demand warrants adding tools beyond the CLI:
- Register a dedicated opt-in `ida` group in `GHYDRA_TOOL_GROUPS` (never in `core`), exposing a curated set of 7–8 tools (`ida_status`, `ida_survey`, `ida_functions`, `ida_decompile`, `ida_disassemble`, `ida_xrefs`, `ida_sync`, `ida_call`).
- Follow [`AGENTS.md`](../../AGENTS.md) rules: no `port` parameter on local tools (use optional `ida_port` / `url` only if disambiguating IDA instances), never name a parameter `arguments`, and declare `ida_call`'s JSON payload via `Annotated[str, BeforeValidator(...)]`.

---

## 7. Operational & Licensing Constraints

1. **Hex-Rays licensing:** Local analyst automation (`ida-pro-mcp` in GUI or personal `idalib`/`ida-domain` 9.1+) requires a valid local IDA Pro seat; Hex-Rays decompilation additionally requires per-architecture Decompiler licenses. Shared servers, team CI, or multi-user workers require Hex-Rays OEM/Headless licensing and remain out of scope.
2. **Database locking:** An `.i64`/`.idb` open in the IDA GUI holds an exclusive lock; `idalib-mcp` cannot open the same `.i64` concurrently in write mode.
3. **UI / Main-thread affinity:** Delegated to `ida-pro-mcp` (`@idasync` + `MainThreadPump`), with GhydraMCP surfacing `IDA_BUSY` immediately via `server_health` instead of hanging silently.

---

## 8. Offline Testing & CI Contract

Because public GitHub Actions and Gitea runners cannot install licensed IDA Pro, CI coverage must be 100% deterministic and offline (matching [`tests/test_x64dbg.py`](../../tests/test_x64dbg.py) and [`tests/test_kuna.py`](../../tests/test_kuna.py)):

- Add `tests/test_ida.py` and register `--ida` in `run_tests.py`'s `NO_GHIDRA_SUITES` and `docs/TESTING.md`.
- Fake loopback HTTP server simulating `ida-pro-mcp`:
  - `POST /mcp` (`initialize`, `tools/list`, `tools/call`, `resources/read`) and `GET /output/<uuid>.json`.
  - Fixtures for `server_health` (`status="ok"` and `status="busy"`), `ida://idb/metadata`, `decompile` business errors (`isError: false` + `code: None, error: ...`), `_meta.ida_mcp.output_truncated`, and `discovery.py` `instance_<port>.json` files (including wildcard host normalization).
  - Assertions for opt-in precedence (config > env), non-loopback refusal, `?ext=unsafe` refusal, non-retry (`IDA_UNCERTAIN`) on mutating calls, MD5 mismatch refusal (`IDA_NOT_SAME_BINARY`), and `sync --dry-run` vs `--apply`.
- Keep `scripts/check_docs.py`, `scripts/check_egm_contracts.py`, `scripts/gen_contract.py`, and `tests/test_formatter_interface.py` green.

---

## 9. Phased Rollout & Open Questions

### Phases
- **Phase 1 — CLI-first MVP:** `ghydra/ida.py`, `ghydra/cli/ida.py`, formatters, `ghydra doctor`, `instances/status/survey/functions/decompile/disasm/xrefs/strings/call`, MD5+RVA validation, and `tests/test_ida.py` in `--no-ghidra`.
- **Phase 2 — Cross-tool value:** `ghydra ida sync --dry-run/--apply`, `ghydra report --with-ida`, and (if requested) the opt-in `ida` MCP tool group.
- **Phase 3 — Optional direct `idalib` exports:** only if users need headless IDA exports without running `idalib-mcp`, using `~/.ghydra/ida/<digest>/` and `ida://export/<digest>/...` resources per [`KUNA-MCP-ANALYSIS.md`](../KUNA-MCP-ANALYSIS.md).

### Open Questions for Sign-Off
1. Should Phase 1 ship **CLI-only** (`ghydra ida ...` + `ghydra report --with-ida`), or also expose the curated `ida_*` MCP group immediately?
2. Should `ghydra/target.py` (`TargetDescriptor`) be generalized to accept an optional `md5` field and `ida` peer source alongside `x64dbg`, keeping `CONTRACT_VERSION = 1` backwards-compatible?
3. For `ghydra ida sync`, should Phase 1/2 limit bidirectional sync to function names and comments, or include C prototypes (`apply_types` / `set_signature`) in the initial sync scope?
