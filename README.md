[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![GitHub release](https://img.shields.io/github/v/release/TeskesLab/GhydraMCP)](https://github.com/TeskesLab/GhydraMCP/releases)
[![API Version](https://img.shields.io/badge/API-v3000-orange)](https://github.com/TeskesLab/GhydraMCP/blob/main/docs/GHIDRA_HTTP_API.md)
[![GitHub stars](https://img.shields.io/github/stars/TeskesLab/GhydraMCP)](https://github.com/TeskesLab/GhydraMCP/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/TeskesLab/GhydraMCP)](https://github.com/TeskesLab/GhydraMCP/network/members)
[![GitHub contributors](https://img.shields.io/github/contributors/TeskesLab/GhydraMCP)](https://github.com/TeskesLab/GhydraMCP/graphs/contributors)
[![Build Status](https://github.com/TeskesLab/GhydraMCP/actions/workflows/build.yml/badge.svg)](https://github.com/TeskesLab/GhydraMCP/actions/workflows/build.yml)

# GhydraMCP

**Ghidra static analysis, x64dbg live debugging, and a second opinion from the
Kuna decompiler — through a CLI or MCP.**

![GhydraMCP logo](images/logo/ghydramcp-logo.png)

## Overview

The Ghidra extension exposes a HATEOAS REST API. The `ghydra` CLI and standalone
MCP bridge use it to inspect functions, decompile code, follow references, and
edit analysis. Multiple CodeBrowser instances can serve different binaries;
headless runs expose the same API without a window.

Optional local integrations connect the
[x64dbg MCP server](https://github.com/duty1g/x64dbg-mcp-server),
[ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp), and
[Kuna](https://github.com/Noelo-Lab/kuna). The bridge exposes
**168 tools in 42 namespaces**, grouped into workflow profiles; see the
[generated catalogue](docs/GHYDRA_TOOLS.md), not a second list here.

**Prefer the CLI** for terminal, scripting, and shell-capable assistants. The
MCP bridge is being deprecated as the recommended integration path, but remains
available for MCP clients and resources.

Analysis leads are not vulnerability proofs, similarity is not identification,
and offline snapshots cannot see later changes. See
[Concepts](docs/GHYDRA_CONCEPTS.md) for budgets, evidence, and limits.

## Installation

### Prerequisites

- Ghidra **11.x or 12.x** and a plugin zip matching its **exact version**.
- Python **3.11+** and **uv** (recommended) or pip for the CLI/bridge.
- Building the plugin additionally requires Maven and **Java 21+**, using the
  JDK required by your Ghidra release.

### Ghidra

1. Download the matching extension zip from
   [Releases](https://github.com/TeskesLab/GhydraMCP/releases).
2. In Ghidra: `File` → `Install Extensions` → `+` → select the zip → `OK`.
3. Restart, open a program in CodeBrowser, then choose
   `File` → `Configure` → `Developer` → tick **Ghidra**.

Installing alone does not enable the plugin. The first CodeBrowser serves port
8192, the next 8193. See [detailed installation](docs/GHYDRA_INSTALLATION.md) for
version matching, updates, virtualenvs, Linux/NixOS, and timeout configuration.

### CLI tool

```bash
git clone https://github.com/TeskesLab/GhydraMCP.git
cd GhydraMCP
uv tool install .
```

For an editable pip/uv environment, follow
[the Python installation guide](docs/GHYDRA_INSTALLATION.md#cli-tool-and-python-dependencies).

## Example session

With an analyzed program open and the plugin enabled:

```bash
ghydra doctor
ghydra instances list
ghydra analysis overview
ghydra functions decompile --name main
ghydra --json functions list --limit 5
```

Use a name present in your binary; `--json` goes **before** the subcommand.
[Getting started](docs/GHYDRA_GETTING_STARTED.md) walks through a first dossier;
[Recipes](docs/GHYDRA_RECIPES.md) covers comparison, evidence, CI, and an
[illustrative assistant session](docs/GHYDRA_RECIPES.md#13-an-illustrative-assistant-session).

## MCP clients

### Client setup

For a stdio MCP client with uv available, use an absolute path to the bridge:

```json
{
  "mcpServers": {
    "ghydra": {
      "command": "uv",
      "args": ["run", "--script", "/ABSOLUTE_PATH_TO/GhydraMCP/bridge_mcp_hydra.py"],
      "env": {"GHIDRA_HYDRA_HOST": "localhost"}
    }
  }
}
```

[Client setup](docs/GHYDRA_MCP_CLIENTS.md) covers Claude Desktop, Claude Code,
Cline, 5ire, Python interpreters, profiles, generated configurations, and
addressable MCP resources. Tool output defaults to text; use
`GHYDRA_MCP_OUTPUT=json` for a raw JSON envelope.

## Documentation

**[Documentation map](docs/DOCUMENTATION.md)** — all guides and reading paths.

| Read | For |
| --- | --- |
| [Getting started](docs/GHYDRA_GETTING_STARTED.md) · [Recipes](docs/GHYDRA_RECIPES.md) | First answers and task workflows |
| [CLI reference](docs/GHYDRA_CLI.md) · [Cheat sheet](docs/GHYDRA_CHEATSHEET.md) | Commands and options |
| [Concepts](docs/GHYDRA_CONCEPTS.md) · [Output formats](docs/GHYDRA_OUTPUT.md) | Evidence, budgets, envelopes, exit codes |
| [Headless](docs/GHYDRA_HEADLESS.md) · [BSim](docs/GHYDRA_BSIM.md) | Runs, reports, and signature comparisons |
| [Remote connections](docs/GHYDRA_CONNECTIONS.md) · [Shared repositories](docs/GHYDRA_REPOSITORIES.md) | Isolated credentials and native Ghidra Server access |
| [Kuna](docs/GHYDRA_KUNA.md) · [x64dbg](docs/GHYDRA_X64DBG.md) | Optional decompiler and debugger integrations |
| [Troubleshooting](docs/GHYDRA_TROUBLESHOOTING.md) · [Error codes](docs/GHYDRA_ERRORS.md) | Failures and remedies |

### API reference

The [HTTP API reference](docs/GHIDRA_HTTP_API.md) documents API **3000**,
including JSON communication, HATEOAS links, pagination, and errors.
The [tool catalogue](docs/GHYDRA_TOOLS.md) also includes the local integrations,
which do not add Ghidra REST endpoints.

### Building from source

See [Installation and building](docs/GHYDRA_INSTALLATION.md#building-from-source)
for Maven setup and plugin-only/complete package builds;
[Contributing](CONTRIBUTING.md) and [Architecture](docs/ARCHITECTURE.md) cover development.

### Testing

[Testing](docs/TESTING.md) describes the suites and their prerequisites.
A skipped Ghidra-dependent suite is not evidence that the integration works.

### What's new

See [CHANGELOG.md](CHANGELOG.md) for release history and API 3000 migration
notes. [REA parity](docs/REA_PARITY.md) and
[Internals](docs/GHYDRA_INTERNALS.md) document the capability comparison and
composed analysis calls.

## Related work

GhydraMCP started as a fork of
[Laurie Wired's GhidraMCP](https://github.com/LaurieWired/GhidraMCP/).
The [x64dbg MCP server](https://github.com/duty1g/x64dbg-mcp-server) and
[Kuna](https://github.com/Noelo-Lab/kuna) are independent projects driven by the
optional integrations, not reimplementations.
[REA](https://github.com/morluto/rea) covers additional formats and headless
investigations; GhydraMCP focuses on Ghidra sessions, a live debugger, and a second
decompiler. None is a drop-in replacement for the others.

## Local Interface & Invariants

Direct root-level Python modules (`bridge_mcp_hydra.py` and `run_tests.py`):

### Root Interface
<details>
<summary>Expand root interface (46 items)</summary>

- Constants & globals: ALLOWED_ORIGINS (GHIDRA_ALLOWED_ORIGINS), active_instances, instances_lock, _scan_lock, _last_quick_scan, DEFAULT_GHIDRA_PORT=8192, DEFAULT_GHIDRA_HOST='localhost', MAX_PORT_ATTEMPTS=256, QUICK_DISCOVERY_RANGE (8192..8201), FULL_DISCOVERY_RANGE (8192..8447), DISCOVERY_PROBE_TIMEOUT=0.2, QUICK_SCAN_TTL=1.0, BRIDGE_VERSION='v3.4.0', REQUIRED_API_VERSION=3000, DEFAULT_TIMEOUT (GHIDRA_TIMEOUT, default 900), DEFAULT_DECOMPILATION_TIMEOUT (GHIDRA_DECOMP_TIMEOUT, default max(DEFAULT_TIMEOUT, 1200)), MAX_BATCH_TARGETS=200, current_instance_port, RAW_OUTPUT (GHYDRA_MCP_OUTPUT in ('json','raw')), ghidra_host (GHIDRA_HYDRA_HOST|GHIDRA_HOST|DEFAULT_GHIDRA_HOST), mcp = FastMCP('GhydraMCP', instructions=...) [bridge_mcp_hydra.py:ALLOWED_ORIGINS,BRIDGE_VERSION,REQUIRED_API_VERSION,MAX_BATCH_TARGETS,mcp]
- Kuna constants: KUNA_ENV_ENABLED='GHYDRA_KUNA', KUNA_ENV_PATH='GHYDRA_KUNA_PATH', KUNA_CONFIG_DIR (~/.ghydra), KUNA_CONFIG_FILE (~/.ghydra/config.json), KUNA_WORK_DIR (~/.ghydra/kuna), KUNA_DEFAULT_TIMEOUT, KUNA_MAX_OUTPUT=8MiB, KUNA_ERROR_CODES (14 codes), KUNA_EXPORT_META='.ghydra.json', KUNA_DIGEST_RE [bridge_mcp_hydra.py:KUNA_ENV_ENABLED,KUNA_ERROR_CODES,KUNA_MAX_OUTPUT,KUNA_EXPORT_META,KUNA_DIGEST_RE]
- HTTP/instance/auth helpers: _http_session(), _get_instance_port(port=None), get_instance_url(port), validate_origin(headers), _extract_requested_decompile_timeout(params=None), _extract_batch_transport_timeout(json_data=None), _connection_never_established(exc), _request_with_connection_retry(method, url, attempts=3, **kwargs), _auth_token(), _auth_headers(), _make_request(method, port, endpoint, params=None, json_data=None, data=None, headers=None) [bridge_mcp_hydra.py:_http_session,_get_instance_port,get_instance_url,validate_origin,_make_request]
- Background task helpers: _task_new(kind, label), _task_view(record), _task_finish(record, status, result=None, error=None), _task_run(record, body, result_of), _task_spawn(kind, label, body, result_of) [bridge_mcp_hydra.py:_task_new,_task_view,_task_finish,_task_run,_task_spawn]
- Kuna helpers: _kuna_config(), _kuna_truthy(value), _kuna_enabled(), _kuna_candidates(), _kuna_binary(), _kuna_error(message, code='KUNA_ERROR'), _kuna_guard(), _kuna_target(binary_path), _kuna_run(args, timeout=None), _kuna_json(args, timeout=None), _kuna_work_dir(binary), _kuna_job_view(job), _kuna_index_records(work_dir), _kuna_export_file(work_dir, suffix), _kuna_find_record(records, function), _kuna_extract_c(work_dir, record, max_bytes), _kuna_extract_asm(work_dir, name, max_bytes), _kuna_export_meta_path(directory), _kuna_write_export_meta(directory, binary, **extra), _kuna_read_export_meta(directory), _kuna_readme_binary(directory), _kuna_export_binary(directory), _kuna_export_state(directory), _kuna_export_covers(state, functions), _kuna_list_exports(), _kuna_resolve_export_dir(reference) [bridge_mcp_hydra.py:_kuna_enabled,_kuna_run,_kuna_json,_kuna_export_state,_kuna_list_exports,_kuna_resolve_export_dir]
- Generated core digest/runbook/hints/cache/diff/fleet/capabilities/contextpack helpers: _core_canonical, _core_digest, _core_stable_result, _CoreBadSteps, _CoreBadEntry, _core_validate_steps(data), _core_parse_goal(goal), _core_cache_fingerprint(program), _core_cache_identity(program), _core_cache_key(identity, kind, request), _core_diff_name_set, _core_diff_names(before, after), _section_diff, _core_diff_snapshots(a, b), _core_fleet_identity_of(program), _core_fleet_merge(seen, kind, target, unreachable=None), _core_build_capability_report(program, imports, strings, include_strings=True), _core_context_classify(question), _core_context_tokens(text) [bridge_mcp_hydra.py:_core_digest,_core_validate_steps,_core_parse_goal,_core_cache_key,_core_diff_snapshots,_core_fleet_merge,_core_build_capability_report,_core_context_classify]
- _core_build_context_pack(question, template, program, sections, budget_tokens=4000) [bridge_mcp_hydra.py:_core_build_context_pack]
- Telemetry constants _CORE_TELEMETRY_MAX_BYTES (1000000), _CORE_TELEMETRY_KEEP_LINES (2000), _CORE_TELEMETRY_INSPECTION_TOOLS, _CORE_TELEMETRY_LISTING_TOOLS and functions _core_telemetry_recent(entries, days, now=None), _core_telemetry_recommendations(entries), _core_telemetry_summarize(entries, days=7, path='') [bridge_mcp_hydra.py:_CORE_TELEMETRY_MAX_BYTES, bridge_mcp_hydra.py:_core_telemetry_recent, bridge_mcp_hydra.py:_core_telemetry_recommendations, bridge_mcp_hydra.py:_core_telemetry_summarize]
- Taint constants _CORE_TAINT_PAGE_LIMIT (1000), _CORE_TAINT_MAX_PAGES (5), _CORE_TAINT_CALL_OPCODES ({7, 8}), _CORE_TAINT_CONFIDENCE_DIRECT, _CORE_TAINT_CONFIDENCE_REACHABLE, _CORE_TAINT_DISCLAIMER and functions _core_taint_looks_like_address, _core_taint_result_of, _core_taint_site_for, _core_taint_address_key, _core_taint_summarize [bridge_mcp_hydra.py:_CORE_TAINT_PAGE_LIMIT, bridge_mcp_hydra.py:_core_taint_looks_like_address, bridge_mcp_hydra.py:_core_taint_result_of, bridge_mcp_hydra.py:_core_taint_site_for, bridge_mcp_hydra.py:_core_taint_address_key, bridge_mcp_hydra.py:_core_taint_summarize]
- Mission constants _CORE_MISSION_VERSION (1), _CORE_MISSION_DEFAULT_CALLS (60), _CORE_MISSION_DEFAULT_TOKENS (200000), _CORE_MISSION_DEFAULT_SECONDS (900), _CORE_MISSION_ERROR_NO_PROGRAM, _CORE_MISSION_ERROR_BUDGET, _CORE_MISSION_ERROR_BAD_FILE, _CORE_MISSION_STATUS_OPEN, _CORE_MISSION_STATUS_VERIFIED, _CORE_MISSION_STATUS_UNVERIFIED, _CORE_MISSION_STATUS_UNKNOWN and functions _core_mission_tokens_of, _core_mission_budget_exhausted, _core_mission_budget_row, _core_mission_dossier [bridge_mcp_hydra.py:_CORE_MISSION_VERSION, bridge_mcp_hydra.py:_core_mission_tokens_of, bridge_mcp_hydra.py:_core_mission_budget_exhausted, bridge_mcp_hydra.py:_core_mission_budget_row, bridge_mcp_hydra.py:_core_mission_dossier]
- class _CoreBSimComparisonError(ValueError) with .code (default 'BSIM_COMPARISON_INVALID'), constant _BSIM_INSTRUCTION_LIMIT (1000), _core_bsim_compare_match(selection, target, reference), _core_bsim_render_comparison(result), and internal _bsim_* helpers (_bsim_identity_error, _bsim_address, _bsim_same_address, _bsim_md5, _bsim_status, _bsim_change, _bsim_value_changes, _bsim_type_parts, _bsim_type_label, _bsim_type_evidence, _bsim_type_roots, _bsim_type_inventory, _bsim_compare_type, _bsim_code, _bsim_unified_diff, _bsim_instructions, _bsim_compare_instructions) [bridge_mcp_hydra.py:_CoreBSimComparisonError, bridge_mcp_hydra.py:_BSIM_INSTRUCTION_LIMIT, bridge_mcp_hydra.py:_core_bsim_compare_match, bridge_mcp_hydra.py:_core_bsim_render_comparison]
- _core_normalize_raw_import(raw=False, language_id=None, image_base=None, compiler_spec=None) and _core_raw_import_arguments(options) [bridge_mcp_hydra.py:_core_normalize_raw_import, bridge_mcp_hydra.py:_core_raw_import_arguments]
- safe_get(port: int, endpoint: str, params: dict | None = None) -> dict [bridge_mcp_hydra.py:safe_get]
- safe_put(port: int, endpoint: str, data: dict, params: dict | None = None) -> dict [bridge_mcp_hydra.py:safe_put]
- safe_post(port: int, endpoint: str, data: Union[dict, str], params: dict | None = None) -> dict [bridge_mcp_hydra.py:safe_post]
- safe_patch(port: int, endpoint: str, data: dict, params: dict | None = None) -> dict [bridge_mcp_hydra.py:safe_patch]
- safe_delete(port: int, endpoint: str, params: dict | None = None) -> dict [bridge_mcp_hydra.py:safe_delete]
- format_error(response: dict) -> str [bridge_mcp_hydra.py:format_error]
- format_functions_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str [bridge_mcp_hydra.py:format_functions_list]
- format_function_info(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_function_info]
- format_decompile(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_decompile]
- format_disassembly(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_disassembly]
- format_xrefs(response: dict, to_addr: str | None = None, from_addr: str | None = None, **kwargs) -> str [bridge_mcp_hydra.py:format_xrefs]
- format_strings(response: dict, offset: int = 0, **kwargs) -> str [bridge_mcp_hydra.py:format_strings]
- format_data_list(response: dict, offset: int = 0, limit: int = 100, **kwargs) -> str [bridge_mcp_hydra.py:format_data_list]
- format_instances(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_instances]
- format_instance_info(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_instance_info]
- format_memory(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_memory]
- format_variables(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_variables]
- format_callgraph(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_callgraph]
- format_dataflow(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_dataflow]
- format_batch_decompile(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_batch_decompile]
- Internal formatting helpers _list_total(response: dict, items: list) -> int, _address_map_text(result: dict) -> str, _xref_line(xref: dict) -> str [bridge_mcp_hydra.py:_list_total, bridge_mcp_hydra.py:_address_map_text, bridge_mcp_hydra.py:_xref_line]
- format_xrefs_by_name(response: dict, name: str | None = None, **kwargs) -> str [bridge_mcp_hydra.py:format_xrefs_by_name]
- format_address_context(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_address_context]
- format_call_path(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_call_path]
- _page_note(response: dict, items: list) -> str [bridge_mcp_hydra.py:_page_note]
- format_callers(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_callers]
- format_callees(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_callees]
- format_function_analysis(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_function_analysis]
- format_overview(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_overview]
- format_structs_list(response: dict, offset: int = 0, **kwargs) -> str [bridge_mcp_hydra.py:format_structs_list]
- format_struct_info(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_struct_info]
- format_project_info(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_project_info]
- format_project_files(response: dict, **kwargs) -> str [bridge_mcp_hydra.py:format_project_files]

- Additional verified root bridge/test-runner symbols omitted for brevity (202 more in `bridge_mcp_hydra.py` and `run_tests.py`).

</details>

### Root Invariants & Side Effects
<details>
<summary>Expand root invariants &amp; side effects (20 items)</summary>

- _http_session() uses a thread-local requests.Session and refreshes/pops the Authorization Bearer header from _auth_token() on every call so GHYDRA_AUTH_TOKEN is applied dynamically and omitted when unset [bridge_mcp_hydra.py:_http_session,_auth_token]
- State-changing requests (POST, PUT, PATCH, DELETE) must pass validate_origin() against ALLOWED_ORIGINS or _make_request fails with ORIGIN_NOT_ALLOWED (403); requests without an Origin header are allowed [bridge_mcp_hydra.py:validate_origin,_make_request]
- _request_with_connection_retry() retries ConnectionError (up to 3 attempts, 0.05 * 2**attempt backoff) only when _connection_never_established() detects a pre-connection refusal (NewConnectionError / connection refused), never after bytes may have been sent [bridge_mcp_hydra.py:_connection_never_established,_request_with_connection_retry]
- _make_request() ensures transport timeouts on decompile endpoints exceed requested/batch timeouts (capped at MAX_BATCH_TARGETS=200 targets + 30s), treats empty 2xx bodies as success, maps HTTP 401 to AUTH_TOKEN_REQUIRED, and normalizes non-dict error fields to {code, message} [bridge_mcp_hydra.py:_extract_batch_transport_timeout,_make_request]
- Background tasks (_bg_tasks, IDs T-0001+) are process-local; when cancel_requested is set while body() executes, _task_run() discards the outcome and marks the task 'cancelled' without interrupting server-side work [bridge_mcp_hydra.py:_task_new,_task_run,_task_spawn]
- Kuna integration is opt-in: explicit kuna.enabled in ~/.ghydra/config.json overrides GHYDRA_KUNA; _kuna_json() enforces UTF-8 decoding and rejects JSON payloads > KUNA_MAX_OUTPUT (8 MiB) with KUNA_TOO_LARGE [bridge_mcp_hydra.py:_kuna_enabled,_kuna_run,_kuna_json]
- Kuna export directories are keyed by a 12-hex-char SHA-256 of '{binary}|{mtime}'; _kuna_index_records() ignores incomplete non-newline-terminated lines; _kuna_export_state() requires no .streaming marker and non-empty records; subset exports (filtered=True) only satisfy requests whose target functions are a subset of exported names [bridge_mcp_hydra.py:_kuna_work_dir,_kuna_index_records,_kuna_export_state,_kuna_export_covers]
- _core_validate_steps() requires a non-empty list (or {'steps': [...]}) of dicts with non-empty string 'endpoint' and method in ('GET','POST','PATCH','PUT','DELETE') [bridge_mcp_hydra.py:_core_validate_steps]
- _core_diff_snapshots() withholds added/removed certainty into added_not_seen/removed_not_seen when the opposing listing is incomplete (*_complete=False) [bridge_mcp_hydra.py:_section_diff,_core_diff_snapshots]
- _core_fleet_merge() ignores entries lacking a non-empty identity and records disagreements when multiple ports for one identity differ on 'present' [bridge_mcp_hydra.py:_core_fleet_merge]
- _core_build_context_pack clamps budget_tokens to at least 200, never drops section 0 (truncating it at a newline boundary if needed), and drops subsequent sections whole if adding them exceeds budget_tokens [bridge_mcp_hydra.py:_core_build_context_pack]
- _core_telemetry_recent clamps days to at least 1, _core_telemetry_recommendations returns at most 5 recommendations, and _core_telemetry_summarize returns at most the top 25 tools sorted by descending call count [bridge_mcp_hydra.py:_core_telemetry_recent, bridge_mcp_hydra.py:_core_telemetry_recommendations, bridge_mcp_hydra.py:_core_telemetry_summarize]
- Initializes module-level FastMCP('GhydraMCP') instance, thread-local requests.Session objects with mutated Authorization headers, and global locks/registries (active_instances, _bg_tasks, _kuna_jobs) [bridge_mcp_hydra.py:mcp,_http_session,_bg_tasks]
- _get_instance_port() and get_instance_url() invoke register_instance(port) when the port is missing from active_instances (and within 8192..65535 for get_instance_url) [bridge_mcp_hydra.py:_get_instance_port,get_instance_url]
- _make_request() performs outbound HTTP requests via _http_session().request() and sleeps between connection-refusal retries [bridge_mcp_hydra.py:_request_with_connection_retry,_make_request]
- _task_spawn() mutates _bg_tasks/_bg_task_counter and spawns daemon threading.Thread workers [bridge_mcp_hydra.py:_task_new,_task_spawn]
- _kuna_run() spawns local external kuna subprocesses via subprocess.run() [bridge_mcp_hydra.py:_kuna_run]
- _kuna_write_export_meta() writes .ghydra.json metadata files inside Kuna export directories (best-effort); other _kuna_* helpers read files and directory listings under ~/.ghydra/config.json and ~/.ghydra/kuna [bridge_mcp_hydra.py:_kuna_config,_kuna_write_export_meta,_kuna_list_exports]
- safe_put, safe_post, and safe_patch mutate a dict `data` argument in-place via data.pop('headers', None) [bridge_mcp_hydra.py:safe_put, bridge_mcp_hydra.py:safe_post, bridge_mcp_hydra.py:safe_patch]
- safe_get, safe_put, safe_post, safe_patch, and safe_delete perform HTTP network I/O to a Ghidra instance by calling _make_request [bridge_mcp_hydra.py:safe_get, bridge_mcp_hydra.py:safe_put, bridge_mcp_hydra.py:safe_post, bridge_mcp_hydra.py:safe_patch, bridge_mcp_hydra.py:safe_delete]

</details>

## Subdirectories & System Boundaries
- ghydra: [`./ghydra/README.md`](./ghydra/README.md) - Click CLI, `ghydra-gateway` MCP server, HTTP client, core logic, formatters, headless/BSim/triage/x64dbg/Kuna drivers
- src: [`./src/README.md`](./src/README.md) - Java Ghidra plugin (`eu.starsong.ghidra.*`) and bundled headless scripts (`src/main/resources/ghidra_scripts`)
- scripts: [`./scripts/README.md`](./scripts/README.md) - Version guard, core/doc/contract codegen, drift checks, and benchmark/setup helpers
- examples: [`./examples/README.md`](./examples/README.md) - Offline twin, CI assertions, mission, and fleet workflow examples
- contract: [`./contract/README.md`](./contract/README.md) - Cross-runtime tool, address-correlation (`TargetDescriptor`), and error-code contracts
- skills/ghydra-cli: [`./skills/ghydra-cli/SKILL.md`](./skills/ghydra-cli/SKILL.md) - Agent skill instructions for driving the `ghydra` CLI

## Global Invariants
- **Java Swing EDT isolation**: Compound/iterating Ghidra DB reads and DTO projections run inside `GhidraSwing.runRead(...)`; decompilation (`DecompilerCache`), `DomainFile.save`, and script execution stay off the EDT (`GhydraPlugin` / `service` / `util`) [src/main/java/eu/starsong/ghidra/util/GhidraSwing.java:runRead].
- **Java transaction ownership**: Program mutations execute only through `TransactionHelper.executeInTransaction(...)` in the service layer, mapping `IllegalArgumentException` to HTTP 400 and rolling back failures [src/main/java/eu/starsong/ghidra/util/TransactionHelper.java:executeInTransaction].
- **Bridge HTTP & concurrency safety**: `bridge_mcp_hydra.py` never holds `instances_lock` across network I/O, uses per-thread `requests.Session` instances with Origin validation (`validate_origin`), and bounds batch/timeout values [bridge_mcp_hydra.py:_http_session,validate_origin].
- **Version & contract consistency**: Plugin/API version (`3000`), generated `ghydra/core` mirrors, CLI commands, docs, and `contract/` schemas must stay synchronized via `scripts/version.py`, `scripts/gen_core.py`, `scripts/check_docs.py`, and `scripts/gen_contract.py` [run_tests.py:NO_GHIDRA_SUITES].
- **Credential & path isolation**: Connection profiles and worker TLS certificates stay in operator-provisioned directories/workers; MCP/CLI tools pass profile IDs rather than raw credentials [src/main/java/eu/starsong/ghidra/connection/ConnectionProfiles.java:ConnectionProfiles].

## Global Side Effects
- Embedded Javalin HTTP servers bind local TCP ports (`8192`–`8447`) and mutate open Ghidra `Program` / `DomainFile` / BSim H2 or repository state under transactions [src/main/java/eu/starsong/ghidra/server/GhydraServerFactory.java:GhydraServerFactory].
- Python bridge (`bridge_mcp_hydra.py`) and CLI (`ghydra`) perform HTTP REST calls to active Ghidra instances, read/write `~/.ghydra/` state (config, sessions, evidence, telemetry, twins), and optionally invoke local `kuna`, `x64dbg`, or `analyzeHeadless` subprocesses [bridge_mcp_hydra.py:main].
- Local `examples/fleet/fleet.sh` and `examples/mission/mission.sh` launch and stop headless Ghidra servers on ephemeral ports [examples/fleet/fleet.sh:cleanup, examples/mission/mission.sh:cleanup].

## System Verification
- Run (offline Python & contract suite): `python3 run_tests.py --no-ghidra`
- Run (Java unit suite): `mvn test`
