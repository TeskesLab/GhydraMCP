"""JSON output formatter."""

import json
from typing import Any, Dict

from .base import BaseFormatter


class JSONFormatter(BaseFormatter):
    """Formatter that outputs raw JSON data.

    This formatter is used when the --json flag is specified.
    It provides machine-readable output suitable for scripting.
    """

    def __init__(self, pretty: bool = True):
        """Initialize JSON formatter.

        Args:
            pretty: Use pretty-printing with indentation
        """
        self.pretty = pretty

    def _format_json(self, data: Any) -> str:
        """Generic JSON formatting helper.

        Args:
            data: Data to format

        Returns:
            JSON string
        """
        if self.pretty:
            return json.dumps(data, indent=2, sort_keys=False)
        return json.dumps(data)

    def format_functions_list(self, data: Dict[str, Any]) -> str:
        """Format function list as JSON."""
        return self._format_json(data)

    def format_function_info(self, data: Dict[str, Any]) -> str:
        """Format function info as JSON."""
        return self._format_json(data)

    def format_decompiled_code(self, data: Dict[str, Any]) -> str:
        """Format decompiled code as JSON."""
        return self._format_json(data)

    def format_disassembly(self, data: Dict[str, Any]) -> str:
        """Format disassembly as JSON."""
        return self._format_json(data)

    def format_memory(self, data: Dict[str, Any]) -> str:
        """Format memory as JSON."""
        return self._format_json(data)

    def format_xrefs(self, data: Dict[str, Any]) -> str:
        """Format xrefs as JSON."""
        return self._format_json(data)

    def format_xrefs_by_name(self, data: Dict[str, Any]) -> str:
        """Format the references to a symbol name as JSON."""
        return self._format_json(data)

    def format_batch_decompile(self, data: Dict[str, Any]) -> str:
        """Format a batch decompilation as JSON."""
        return self._format_json(data)

    def format_address_context(self, data: Dict[str, Any]) -> str:
        """Format what an address holds as JSON."""
        return self._format_json(data)

    def format_call_path(self, data: Dict[str, Any]) -> str:
        """Format a call path as JSON."""
        return self._format_json(data)

    def format_callers(self, data: Dict[str, Any]) -> str:
        """Format the callers of a function as JSON."""
        return self._format_json(data)

    def format_callees(self, data: Dict[str, Any]) -> str:
        """Format the callees of a function as JSON."""
        return self._format_json(data)

    def format_function_analysis(self, data: Dict[str, Any]) -> str:
        """Format everything known about one function as JSON."""
        return self._format_json(data)

    def format_overview(self, data: Dict[str, Any]) -> str:
        """Format the overview of the loaded binary as JSON."""
        return self._format_json(data)

    def format_scalars(self, data: Dict[str, Any]) -> str:
        """Format scalar search results as JSON."""
        return self._format_json(data)

    def format_data_list(self, data: Dict[str, Any]) -> str:
        """Format data list as JSON."""
        return self._format_json(data)

    def format_strings_list(self, data: Dict[str, Any]) -> str:
        """Format strings list as JSON."""
        return self._format_json(data)

    def format_structs_list(self, data: Dict[str, Any]) -> str:
        """Format structs list as JSON."""
        return self._format_json(data)

    def format_struct_info(self, data: Dict[str, Any]) -> str:
        """Format struct info as JSON."""
        return self._format_json(data)

    def format_project_info(self, data: Dict[str, Any]) -> str:
        """Format project info as JSON."""
        return self._format_json(data)

    def format_instances_list(self, data: Dict[str, Any]) -> str:
        """Format instances list as JSON."""
        return self._format_json(data)

    def format_capabilities(self, data: Dict[str, Any]) -> str:
        """Format capabilities as JSON."""
        return self._format_json(data)

    def format_context_pack(self, data: Dict[str, Any]) -> str:
        """Format a context pack as JSON."""
        return self._format_json(data)

    def format_capabilities_summary(self, data: Dict[str, Any]) -> str:
        """Format a capability triage report as JSON."""
        return self._format_json(data)

    def format_simple_result(self, data: Dict[str, Any]) -> str:
        """Format simple result as JSON."""
        return self._format_json(data)

    def format_classes_list(self, data: Dict[str, Any]) -> str:
        """Format classes list as JSON."""
        return self._format_json(data)

    def format_symbols_list(self, data: Dict[str, Any]) -> str:
        """Format symbols list as JSON."""
        return self._format_json(data)

    def format_segments_list(self, data: Dict[str, Any]) -> str:
        """Format segments list as JSON."""
        return self._format_json(data)

    def format_namespaces_list(self, data: Dict[str, Any]) -> str:
        """Format namespaces list as JSON."""
        return self._format_json(data)

    def format_variables_list(self, data: Dict[str, Any]) -> str:
        """Format variables list as JSON."""
        return self._format_json(data)

    def format_datatypes_list(self, data: Dict[str, Any]) -> str:
        """Format datatypes list as JSON."""
        return self._format_json(data)

    def format_callgraph(self, data: Dict[str, Any]) -> str:
        """Format callgraph as JSON."""
        return self._format_json(data)

    def format_dataflow(self, data: Dict[str, Any]) -> str:
        """Format dataflow as JSON."""
        return self._format_json(data)

    def format_kuna(self, data: Dict[str, Any]) -> str:
        """Format a Kuna result as JSON."""
        return self._format_json(data)

    def format_x64dbg(self, data: Dict[str, Any]) -> str:
        """Format an x64dbg MCP server result as JSON."""
        return self._format_json(data)

    def format_error(self, error: Exception) -> str:
        """Format error as JSON."""
        error_dict = {
            "error": {
                "type": error.__class__.__name__,
                "message": str(error)
            }
        }
        if hasattr(error, 'code'):
            error_dict["error"]["code"] = error.code
        return self._format_json(error_dict)

    def format_connections(self, data: Dict[str, Any]) -> str:
        """Return the safe catalog envelope as JSON."""
        return self._format_json(data)

    def format_repository(self, data: Dict[str, Any]) -> str:
        """Return native repository state and outcomes as JSON."""
        return self._format_json(data)

    def format_bsim_overview(self, data: Dict[str, Any]) -> str:
        """Return the complete bounded overview envelope."""
        return self._format_json(data)

    def format_bsim_batch_query(self, data: Dict[str, Any]) -> str:
        """Return the complete explicit-source query envelope."""
        return self._format_json(data)

    def format_bsim_comparison(self, data: Dict[str, Any]) -> str:
        """Return the complete identity-bound comparison envelope."""
        return self._format_json(data)

    def format_bsim_prepare_apply(self, data: Dict[str, Any]) -> str:
        """Return all native preparation evidence and the opaque apply token."""
        return self._format_json(data)

    def format_bsim_apply_match(self, data: Dict[str, Any]) -> str:
        """Return the complete native application outcome."""
        return self._format_json(data)

    def format_search_results(self, data: Dict[str, Any]) -> str:
        """Return the unified search hits as JSON."""
        return self._format_json(data)

    def format_batch_result(self, data: Dict[str, Any]) -> str:
        """Return the outcome of a batch of analysis edits as JSON."""
        return self._format_json(data)

    def format_programs_list(self, data: Dict[str, Any]) -> str:
        """Return the program listing as JSON."""
        return self._format_json(data)

    def format_patch_result(self, data: Dict[str, Any]) -> str:
        """Return the assemble-and-apply preview as JSON."""
        return self._format_json(data)

    def format_snapshot_info(self, data: Dict[str, Any]) -> str:
        """Return a stored decompilation snapshot as JSON."""
        return self._format_json(data)

    def format_decompile_diff(self, data: Dict[str, Any]) -> str:
        """Return the decompilation diff as JSON."""
        return self._format_json(data)

    def format_decompile_job(self, data: Dict[str, Any]) -> str:
        """Return the state of a background decompilation as JSON."""
        return self._format_json(data)

    def format_struct_suggestions(self, data: Dict[str, Any]) -> str:
        """Return the suggested struct layout as JSON."""
        return self._format_json(data)

    def format_undo_state(self, data: Dict[str, Any]) -> str:
        """Return the undo and redo state as JSON."""
        return self._format_json(data)

    def format_undo_result(self, data: Dict[str, Any]) -> str:
        """Return the outcome of an undo or a redo as JSON."""
        return self._format_json(data)

    def format_ida(self, data: Dict[str, Any]) -> str:
        """Return the IDA Pro MCP payload as JSON."""
        return self._format_json(data)

    def format_frida(self, data: Dict[str, Any]) -> str:
        """Return the Frida instrumentation payload as JSON."""
        return self._format_json(data)

    def format_emu(self, data: Dict[str, Any]) -> str:
        """Return the micro-emulator sandbox payload as JSON."""
        return self._format_json(data)

    def format_triage(self, data: Dict[str, Any]) -> str:
        """Return the deep binary triage or extraction payload as JSON."""
        return self._format_json(data)
