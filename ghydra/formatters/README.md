# Ghydra Output Formatters (`ghydra/formatters`)

## Overview
Formatter interface (`BaseFormatter`) and concrete JSON and Rich table renderers for CLI output.

## Interface
<details>
<summary>Expand interface (66 items)</summary>

- __all__ exports BaseFormatter, JSONFormatter, TableFormatter [ghydra/formatters/__init__.py:__all__]
- class BaseFormatter(ABC) with 57 abstract methods: format_functions_list, format_function_info, format_decompiled_code, format_disassembly, format_memory, format_xrefs, format_xrefs_by_name, format_batch_decompile, format_address_context, format_call_path, format_callers, format_callees, format_function_analysis, format_overview, format_data_list, format_strings_list, format_structs_list, format_struct_info, format_project_info, format_instances_list, format_capabilities, format_context_pack, format_capabilities_summary, format_simple_result, format_kuna, format_x64dbg, format_callgraph, format_classes_list, format_dataflow, format_datatypes_list, format_namespaces_list, format_scalars, format_segments_list, format_symbols_list, format_variables_list, format_error, format_connections, format_repository, format_bsim_overview, format_bsim_batch_query, format_bsim_comparison, format_bsim_prepare_apply, format_bsim_apply_match, format_search_results, format_batch_result, format_programs_list, format_patch_result, format_snapshot_info, format_decompile_diff, format_decompile_job, format_struct_suggestions, format_undo_state, format_undo_result, format_ida, format_frida, format_emu, format_triage [ghydra/formatters/base.py:BaseFormatter]
- class JSONFormatter(BaseFormatter) with __init__(self, pretty: bool = True), _format_json(self, data: Any) -> str, and concrete implementations of all 57 BaseFormatter methods [ghydra/formatters/json_formatter.py:JSONFormatter]
- def _page_total(data: Dict[str, Any]) -> int | None [ghydra/formatters/table_formatter.py:_page_total]
- def _page_note(data: Dict[str, Any], items: list) -> str [ghydra/formatters/table_formatter.py:_page_note]
- class TableFormatter(BaseFormatter) with __init__(use_colors: bool = True) and _capture(renderable) -> str [ghydra/formatters/table_formatter.py:TableFormatter]
- TableFormatter.format_functions_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_functions_list]
- TableFormatter.format_function_info(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_function_info]
- TableFormatter._address_map_table(result) -> Table | None [ghydra/formatters/table_formatter.py:TableFormatter._address_map_table]
- TableFormatter.format_decompiled_code(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_decompiled_code]
- TableFormatter.format_disassembly(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_disassembly]
- TableFormatter.format_memory(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_memory]
- TableFormatter.format_xrefs(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_xrefs]
- TableFormatter.format_xrefs_by_name(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_xrefs_by_name]
- TableFormatter.format_batch_decompile(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_batch_decompile]
- TableFormatter.format_address_context(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_address_context]
- TableFormatter._xref_line(xref) -> str [ghydra/formatters/table_formatter.py:TableFormatter._xref_line]
- TableFormatter.format_call_path(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_call_path]
- TableFormatter.format_callers(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_callers]
- TableFormatter.format_callees(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_callees]
- TableFormatter.format_function_analysis(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_function_analysis]
- TableFormatter.format_overview(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_overview]
- TableFormatter.format_scalars(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_scalars]
- TableFormatter.format_data_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_data_list]
- TableFormatter.format_strings_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_strings_list]
- TableFormatter.format_structs_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_structs_list]
- TableFormatter.format_struct_info(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_struct_info]
- TableFormatter.format_project_info(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_project_info]
- TableFormatter.format_instances_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_instances_list]
- TableFormatter.format_capabilities(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_capabilities]
- TableFormatter.format_context_pack(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_context_pack]
- TableFormatter.format_capabilities_summary(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_capabilities_summary]
- TableFormatter.format_simple_result(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_simple_result]
- TableFormatter.format_classes_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_classes_list]
- TableFormatter.format_symbols_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_symbols_list]
- TableFormatter.format_segments_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_segments_list]
- TableFormatter.format_namespaces_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_namespaces_list]
- TableFormatter.format_variables_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_variables_list]
- TableFormatter.format_datatypes_list(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_datatypes_list]
- TableFormatter.format_callgraph(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_callgraph]
- TableFormatter.format_dataflow(data) -> str [ghydra/formatters/table_formatter.py:TableFormatter.format_dataflow]
- TableFormatter.format_x64dbg(data) -> str (handles kinds: status, tools, dry_run, call, target, breakpoint_at, go_to) [ghydra/formatters/table_formatter.py:TableFormatter.format_x64dbg]
- TableFormatter.format_kuna(data) -> str (kinds in L1296-1444: status, summary, functions, decompile, disassemble) [ghydra/formatters/table_formatter.py:TableFormatter.format_kuna]
- [ghydra/formatters/table_formatter.py:TableFormatter] continuation of payload-kind formatter handling `kind` in {"read", "strings", "crypto", "xrefs", "unpack", "export", "export-read"} (L1445-1589)
- [ghydra/formatters/table_formatter.py:TableFormatter.format_error] `format_error(self, error: Exception) -> str` formats `GhidraAPIError` with `[error.code]` or generic `Exception`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_connections] `format_connections(self, data: Dict[str, Any]) -> str` renders worker connection profiles table (`id`, `kind`, `backend`, `permissions`)
- [ghydra/formatters/table_formatter.py:TableFormatter.format_repository] `format_repository(self, data: Dict[str, Any]) -> str` renders `data['result']` as syntax-highlighted JSON
- [ghydra/formatters/table_formatter.py:TableFormatter.format_bsim_overview] `format_bsim_overview(self, data: Dict[str, Any]) -> str` delegates to `_format_bsim_multi`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_bsim_batch_query] `format_bsim_batch_query(self, data: Dict[str, Any]) -> str` delegates to `_format_bsim_multi`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_bsim_comparison] `format_bsim_comparison(self, data: Dict[str, Any]) -> str` delegates to `ghydra.core.bsim_compare.render_comparison`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_bsim_prepare_apply] `format_bsim_prepare_apply(self, data: Dict[str, Any]) -> str` formats preview/dry-run heading and JSON `result`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_bsim_apply_match] `format_bsim_apply_match(self, data: Dict[str, Any]) -> str` formats apply confirmation heading and JSON `result`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_search_results] `format_search_results(self, data: Dict[str, Any]) -> str` renders unified search summary and hits table (`Kind`, `Name`, `Address`, `Snippet`, `Score`)
- [ghydra/formatters/table_formatter.py:TableFormatter.format_batch_result] `format_batch_result(self, data: Dict[str, Any]) -> str` renders batch applied/failed/rolledBack summary and per-operation table
- [ghydra/formatters/table_formatter.py:TableFormatter.format_programs_list] `format_programs_list(self, data: Dict[str, Any]) -> str` renders paginated project programs table (`Name`, `Path`, `Project`, `Version`, `Open`) using `_page_total` and `_page_note`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_patch_result] `format_patch_result(self, data: Dict[str, Any]) -> str` renders patch preview/applied status, address, length, before/after hex, and optional assembly
- [ghydra/formatters/table_formatter.py:TableFormatter.format_snapshot_info] `format_snapshot_info(self, data: Dict[str, Any]) -> str` renders decompilation snapshot function, hash, timestamp, and line count
- [ghydra/formatters/table_formatter.py:TableFormatter.format_decompile_diff] `format_decompile_diff(self, data: Dict[str, Any]) -> str` renders decompilation diff summary (`+added -removed ~changed`) and colorized line diff
- [ghydra/formatters/table_formatter.py:TableFormatter.format_decompile_job] `format_decompile_job(self, data: Dict[str, Any]) -> str` renders background decompile job status, error, and optional C syntax-highlighted decompilation
- [ghydra/formatters/table_formatter.py:TableFormatter.format_struct_suggestions] `format_struct_suggestions(self, data: Dict[str, Any]) -> str` renders per-base struct layout suggestion tables (`Offset`, `Size`, `Accesses`, `Type hint`)
- [ghydra/formatters/table_formatter.py:TableFormatter.format_undo_state] `format_undo_state(self, data: Dict[str, Any]) -> str` renders undo/redo availability and numbered undo/redo transaction stacks
- [ghydra/formatters/table_formatter.py:TableFormatter.format_undo_result] `format_undo_result(self, data: Dict[str, Any]) -> str` renders undone/redone transaction steps and remaining undo/redo flags
- [ghydra/formatters/table_formatter.py:TableFormatter.format_ida] `format_ida(self, data: Dict[str, Any]) -> str` renders IDA Pro MCP payloads across instances, status, survey, functions, decompile, disasm, xrefs, strings, correlate, sync, export, exports, export_read, and dry_run kinds
- [ghydra/formatters/table_formatter.py:TableFormatter.format_frida] `format_frida(self, data: Dict[str, Any]) -> str` renders Frida status, processes, modules, capture, captures, compare, correlate, dump_memory, and script payloads
- [ghydra/formatters/table_formatter.py:TableFormatter.format_emu] `format_emu(self, data: Dict[str, Any]) -> str` renders Unicorn micro-emulator status, run, function, and trace_values payloads
- [ghydra/formatters/table_formatter.py:TableFormatter.format_triage] `format_triage(self, data: Dict[str, Any]) -> str` renders deep triage status, layout, capa, floss, and extract payloads

</details>

</details>

## Invariants
<details>
<summary>Expand invariants (21 items)</summary>

- BaseFormatter subclasses cannot be instantiated without implementing all 57 @abstractmethod hooks [ghydra/formatters/base.py:BaseFormatter]
- JSONFormatter._format_json uses indent=2 and sort_keys=False when self.pretty is truthy, otherwise compact json.dumps(data) [ghydra/formatters/json_formatter.py:JSONFormatter._format_json]
- JSONFormatter.format_error emits {"error": {"type": error.__class__.__name__, "message": str(error)}} and adds "code": error.code only when hasattr(error, 'code') [ghydra/formatters/json_formatter.py:JSONFormatter.format_error]
- _page_total returns None unless data["meta"] is a dict and meta["total"] is an int >= 0 [ghydra/formatters/table_formatter.py:_page_total]
- _page_note returns "" when _page_total(data) is None or <= len(items); otherwise returns pagination guidance referencing --offset and --limit [ghydra/formatters/table_formatter.py:_page_note]
- Color output is enabled only when use_colors is truthy, NO_COLOR is unset/falsy, and sys.stdout.isatty() is True; _capture mirrors this setting so piped output stays free of ANSI escapes [ghydra/formatters/table_formatter.py:TableFormatter.__init__]
- _address_map_table returns None unless result['addressMap'] is a non-empty list of dicts containing non-None 'line' and 'address' [ghydra/formatters/table_formatter.py:TableFormatter._address_map_table]
- format_decompiled_code checks decompiled/decompilation/ccode/decompiled_text, appends retry advisory lines when retry_recommended is truthy unless already present case-insensitively, and groups Syntax with _address_map_table only if present [ghydra/formatters/table_formatter.py:TableFormatter.format_decompiled_code]
- format_memory accepts both 'hex' (contiguous) and 'hexBytes' (space-delimited) and renders 16 bytes per line with offset and ASCII column [ghydra/formatters/table_formatter.py:TableFormatter.format_memory]
- Xref formatters accept both camelCase (fromAddress, toAddress, fromFunction) and legacy snake_case (from_addr, to_addr, from_function) keys [ghydra/formatters/table_formatter.py:TableFormatter.format_xrefs]
- TableFormatter truncates function signatures to 100 chars, data string values >50 chars to 47+'...', string values >80 chars to 77+'...', and x64dbg tool first-line descriptions >110 chars to 107+'...' [ghydra/formatters/table_formatter.py:TableFormatter.format_functions_list]
- format_segments_list falls back from isRead/isWrite/isExecute/isInitialized to readable/writable/executable/initialized [ghydra/formatters/table_formatter.py:TableFormatter.format_segments_list]
- format_callgraph enforces a 200-node budget per callers/callees tree and appends '...' when exhausted [ghydra/formatters/table_formatter.py:TableFormatter.format_callgraph]
- format_capabilities_summary shows at most 2 evidence items per finding; format_kuna(kind='summary') shows at most 10 largest functions [ghydra/formatters/table_formatter.py:TableFormatter.format_capabilities_summary]
- format_x64dbg(kind='dry_run') explicitly states 'dry run: nothing was sent to the debugger'; bracketed external text in context_pack, x64dbg, and kuna is escaped via rich.markup.escape [ghydra/formatters/table_formatter.py:TableFormatter.format_x64dbg]
- [ghydra/formatters/table_formatter.py:TableFormatter.format_connections] only renders `id`, `kind`, `backend`, and `permissions` from connection profile rows, omitting credential store entries
- [ghydra/formatters/table_formatter.py:TableFormatter._format_bsim_multi] treats `complete` as `"yes"` only when `result.get("complete") is True` (and warns per row whenever `row.get("complete") is not True`); in `"overview"` mode with `has_more`, emits a `Next:` CLI command stamped with `--expected-program` and `--expected-modification`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_bsim_apply_match] reports `"Applied prepared signature and types."` only when `isinstance(result, dict) and result.get("applied") is True`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_bsim_prepare_apply] always states no changes were applied (`"Dry run: no changes applied."` or preview reminder)
- [ghydra/formatters/table_formatter.py:TableFormatter.format_patch_result] distinguishes applied vs preview strictly via `bool(result.get("applied"))`
- [ghydra/formatters/table_formatter.py:TableFormatter.format_undo_result] selects `undone` branch when `result.get("undone") is not None`, otherwise `redone`

</details>

## Side Effects
- Reads os.environ['NO_COLOR'] and checks sys.stdout.isatty() during TableFormatter.__init__ [ghydra/formatters/table_formatter.py:TableFormatter.__init__]
- Allocates rich.console.Console instances and writes rendered output to an in-memory io.StringIO buffer in _capture [ghydra/formatters/table_formatter.py:TableFormatter._capture]

## Verification
- Run: `python3 run_tests.py --formatters --formatter-interface`
