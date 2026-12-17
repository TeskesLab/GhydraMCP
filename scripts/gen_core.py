"""Generate the bridge's copy of the core modules (I1).

The bridge ships as **one file** and must not import the ``ghydra`` package, so
the pure helpers it shares with the CLI are duplicated. This script removes the
duplication for the modules listed in ``CORE_MODULES``: it reads each one,
renames its public names into the bridge's private namespace, and writes them
into ``bridge_mcp_hydra.py`` between markers.

    python scripts/gen_core.py            # write the regions
    python scripts/gen_core.py --check    # fail when a region is stale

The check is what makes the mechanism trustworthy: CI runs it, so a change to a
core module that was not regenerated fails instead of silently leaving the two
surfaces disagreeing — which is exactly the failure mode I1 exists to remove.

Only **pure functions** belong in a core module. A generated copy of a pure
function is identical on both sides; anything with I/O or hidden state is not.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BRIDGE = os.path.join(ROOT, "bridge_mcp_hydra.py")

BEGIN = "# >>> generated from {source} ({digest}) — edit the core, then run scripts/gen_core.py"
END = "# <<< end generated from {source}"

#: The core modules that are generated into the bridge, in order.
CORE_MODULES = (
    "ghydra/core/digest.py",
    "ghydra/core/runbook.py",
    "ghydra/core/hints.py",
    "ghydra/core/cache.py",
    "ghydra/core/diff.py",
    "ghydra/core/fleet.py",
    "ghydra/core/capabilities.py",
    "ghydra/core/contextpack.py",
    "ghydra/core/telemetry.py",
    "ghydra/core/taint.py",
    "ghydra/core/mission.py",
    "ghydra/core/bsim_compare.py",
    "ghydra/core/raw_import.py",
    "ghydra/core/ida_sync.py",
    "ghydra/core/frida_trace.py",
    "ghydra/core/emu_core.py",
    "ghydra/core/deep_triage.py",
)

#: Per module, the public name -> the private name the bridge uses.
CORE_RENAMES = {
    "ghydra/core/digest.py": {
        "VOLATILE_KEYS": "_CORE_VOLATILE_KEYS",
        "canonical": "_core_canonical",
        "digest": "_core_digest",
        "stable_result": "_core_stable_result",
    },
    "ghydra/core/runbook.py": {
        "RUNBOOK_METHODS": "_CORE_RUNBOOK_METHODS",
        "BadSteps": "_CoreBadSteps",
        "BadEntry": "_CoreBadEntry",
        "validate_steps": "_core_validate_steps",
    },
    "ghydra/core/cache.py": {
        "CACHE_VERSION": "_CORE_CACHE_VERSION",
        "IDENTITY_FIELDS": "_CORE_CACHE_IDENTITY_FIELDS",
        "STATISTIC_FIELDS": "_CORE_CACHE_STATISTIC_FIELDS",
        "FINGERPRINT_FIELDS": "_CORE_CACHE_FINGERPRINT_FIELDS",
        "identity_from_program": "_core_cache_identity",
        "cache_key": "_core_cache_key",
        "fingerprint_from_program": "_core_cache_fingerprint",
        # Names the module imports (imports are stripped from the generated
        # block, so the bridge's own generated name is used instead).
        "digest": "_core_digest",
    },
    "ghydra/core/diff.py": {
        "PROGRAM_FIELDS": "_CORE_DIFF_PROGRAM_FIELDS",
        "name_set": "_core_diff_name_set",
        "diff_names": "_core_diff_names",
        "diff_snapshots": "_core_diff_snapshots",
        # The fingerprint lives in the cache module, and the imports are
        # stripped from the generated block.
        "FINGERPRINT_FIELDS": "_CORE_CACHE_FINGERPRINT_FIELDS",
        "fingerprint_from_program": "_core_cache_fingerprint",
    },
    "ghydra/core/fleet.py": {
        "KINDS": "_CORE_FLEET_KINDS",
        "IDENTITY_FIELDS": "_CORE_FLEET_IDENTITY_FIELDS",
        "program_identity_of": "_core_fleet_identity_of",
        "merge_answers": "_core_fleet_merge",
    },
    "ghydra/core/capabilities.py": {
        "CAPABILITY_RULES": "_CORE_CAPABILITY_RULES",
        "_IMPORT_KEYS": "_CORE_CAP_IMPORT_KEYS",
        "_STRING_KEYS": "_CORE_CAP_STRING_KEYS",
        "_ADDRESS_KEYS": "_CORE_CAP_ADDRESS_KEYS",
        "_items": "_core_cap_items",
        "_text": "_core_cap_text",
        "_address": "_core_cap_address",
        "_evidence": "_core_cap_evidence",
        "build_capability_report": "_core_build_capability_report",
    },
    "ghydra/core/contextpack.py": {
        "TEMPLATES": "_CORE_CONTEXT_TEMPLATES",
        "_CHAR_PER_TOKEN": "_CORE_CONTEXT_CHAR_PER_TOKEN",
        "classify_question": "_core_context_classify",
        "estimate_tokens": "_core_context_tokens",
        "build_context_pack": "_core_build_context_pack",
    },
    "ghydra/core/telemetry.py": {
        "MAX_BYTES": "_CORE_TELEMETRY_MAX_BYTES",
        "KEEP_LINES": "_CORE_TELEMETRY_KEEP_LINES",
        "INSPECTION_TOOLS": "_CORE_TELEMETRY_INSPECTION_TOOLS",
        "LISTING_TOOLS": "_CORE_TELEMETRY_LISTING_TOOLS",
        "filter_recent": "_core_telemetry_recent",
        "recommendations": "_core_telemetry_recommendations",
        "summarize": "_core_telemetry_summarize",
    },
    "ghydra/core/taint.py": {
        "PAGE_LIMIT": "_CORE_TAINT_PAGE_LIMIT",
        "MAX_PAGES": "_CORE_TAINT_MAX_PAGES",
        "CALL_OPCODES": "_CORE_TAINT_CALL_OPCODES",
        "CONFIDENCE_DIRECT": "_CORE_TAINT_CONFIDENCE_DIRECT",
        "CONFIDENCE_REACHABLE": "_CORE_TAINT_CONFIDENCE_REACHABLE",
        "DISCLAIMER": "_CORE_TAINT_DISCLAIMER",
        "result_of": "_core_taint_result_of",
        "site_for": "_core_taint_site_for",
        "address_key": "_core_taint_address_key",
        "summarize": "_core_taint_summarize",
        "looks_like_address": "_core_taint_looks_like_address",
    },
    "ghydra/core/mission.py": {
        "MISSION_VERSION": "_CORE_MISSION_VERSION",
        "DEFAULT_CALLS": "_CORE_MISSION_DEFAULT_CALLS",
        "DEFAULT_TOKENS": "_CORE_MISSION_DEFAULT_TOKENS",
        "DEFAULT_SECONDS": "_CORE_MISSION_DEFAULT_SECONDS",
        "ERROR_NO_PROGRAM": "_CORE_MISSION_ERROR_NO_PROGRAM",
        "ERROR_BUDGET": "_CORE_MISSION_ERROR_BUDGET",
        "ERROR_BAD_FILE": "_CORE_MISSION_ERROR_BAD_FILE",
        "STATUS_OPEN": "_CORE_MISSION_STATUS_OPEN",
        "STATUS_VERIFIED": "_CORE_MISSION_STATUS_VERIFIED",
        "STATUS_UNVERIFIED": "_CORE_MISSION_STATUS_UNVERIFIED",
        "STATUS_UNKNOWN": "_CORE_MISSION_STATUS_UNKNOWN",
        "tokens_of": "_core_mission_tokens_of",
        "budget_exhausted": "_core_mission_budget_exhausted",
        "budget_row": "_core_mission_budget_row",
        "dossier": "_core_mission_dossier",
    },
    "ghydra/core/hints.py": {
        "HINT_PATTERNS": "_CORE_HINT_PATTERNS",
        "parse_goal": "_core_parse_goal",
    },
    "ghydra/core/bsim_compare.py": {
        "BSimComparisonError": "_CoreBSimComparisonError",
        "compare_match": "_core_bsim_compare_match",
        "render_comparison": "_core_bsim_render_comparison",
    },
    "ghydra/core/raw_import.py": {
        "normalize_raw_import": "_core_normalize_raw_import",
        "raw_import_arguments": "_core_raw_import_arguments",
    },
    "ghydra/core/ida_sync.py": {
        "SYNC_DIRECTIONS": "_CORE_IDA_SYNC_DIRECTIONS",
        "MAX_EXPORT_STEM_LEN": "_CORE_IDA_MAX_EXPORT_STEM_LEN",
        "WINDOWS_RESERVED_STEMS": "_CORE_IDA_WINDOWS_RESERVED_STEMS",
        "_GENERIC_NAME_RE": "_CORE_IDA_GENERIC_NAME_RE",
        "_PATH_DRIVE_RE": "_CORE_IDA_PATH_DRIVE_RE",
        "IDALIB_EXPORT_SCRIPT": "_CORE_IDALIB_EXPORT_SCRIPT",
        "_NON_IMAGE_SPACES": "_CORE_IDA_NON_IMAGE_SPACES",
        "is_image_address_space": "_core_ida_is_image_address_space",
        "parse_ea_with_space": "_core_ida_parse_ea_with_space",
        "is_generic_name": "_core_ida_is_generic_name",
        "safe_function_slug": "_core_ida_safe_function_slug",
        "allocate_unique_slug": "_core_ida_allocate_unique_slug",
        "existing_export_stems": "_core_ida_existing_export_stems",
        "parse_ea": "_core_ida_parse_ea",
        "is_valid_md5": "_core_ida_is_valid_md5",
        "normalize_binary_path": "_core_ida_normalize_binary_path",
        "format_endpoint_url": "_core_ida_format_endpoint_url",
        "verify_binary_identity": "_core_ida_verify_binary_identity",
        "render_export_readme": "_core_ida_render_export_readme",
        "tally_ida_mutations": "_core_ida_tally_ida_mutations",
        "matched_pairs": "_core_ida_matched_pairs",
        "extract_disasm_entry_comment": "_core_ida_extract_disasm_entry_comment",
        "next_disasm_offset": "_core_ida_next_disasm_offset",
        "cursor_incomplete": "_core_ida_cursor_incomplete",
        "disasm_comment_hydration_incomplete": "_core_ida_disasm_comment_hydration_incomplete",
        "normalize_page_payload": "_core_ida_normalize_page_payload",
        "export_session_matches": "_core_ida_export_session_matches",
        "export_covers": "_core_ida_export_covers",
        "select_filtered_functions": "_core_ida_select_filtered_functions",
        "resolve_export_record": "_core_ida_resolve_export_record",
        "plan_sync": "_core_ida_plan_sync",
    },
    "ghydra/core/frida_trace.py": {
        "MAX_CAPTURE_EVENTS": "_CORE_FRIDA_MAX_CAPTURE_EVENTS",
        "MAX_HOOKS": "_CORE_FRIDA_MAX_HOOKS",
        "MAX_DURATION_SEC": "_CORE_FRIDA_MAX_DURATION_SEC",
        "MAX_ARG_PREVIEW": "_CORE_FRIDA_MAX_ARG_PREVIEW",
        "MAX_DUMP_BYTES": "_CORE_FRIDA_MAX_DUMP_BYTES",
        "MAX_OBSERVED_STRINGS": "_CORE_FRIDA_MAX_OBSERVED_STRINGS",
        "MAX_COMPARISON_DIFFS": "_CORE_FRIDA_MAX_COMPARISON_DIFFS",
        "VALID_ARG_TYPES": "_CORE_FRIDA_VALID_ARG_TYPES",
        "_CAPTURE_ID_RE": "_CORE_FRIDA_CAPTURE_ID_RE",
        "_HEX_EA_RE": "_CORE_FRIDA_HEX_EA_RE",
        "_NON_IMAGE_SPACES": "_CORE_FRIDA_NON_IMAGE_SPACES",
        "validate_capture_id": "_core_frida_validate_capture_id",
        "capture_digest": "_core_frida_capture_digest",
        "parse_frida_ea": "_core_frida_parse_ea",
        "normalize_hook_specs": "_core_frida_normalize_hook_specs",
        "build_capture_agent_js": "_core_frida_build_capture_agent_js",
        "summarize_capture": "_core_frida_summarize_capture",
        "compare_process_captures": "_core_frida_compare_process_captures",
        "_normalize_module_identity": "_core_frida_normalize_module_identity",
        "_module_matches_program": "_core_frida_module_matches_program",
        "correlate_capture_with_static": "_core_frida_correlate_capture_with_static",
    },
    "ghydra/core/emu_core.py": {
        "MAX_EMU_STEPS": "_CORE_EMU_MAX_STEPS",
        "MAX_EMU_TIMEOUT_SEC": "_CORE_EMU_MAX_TIMEOUT_SEC",
        "MAX_EMU_CODE_BYTES": "_CORE_EMU_MAX_CODE_BYTES",
        "MAX_EMU_MEM_REGIONS": "_CORE_EMU_MAX_MEM_REGIONS",
        "MAX_EMU_ARG_BYTES": "_CORE_EMU_MAX_ARG_BYTES",
        "MAX_EMU_TOTAL_MAPPED": "_CORE_EMU_MAX_TOTAL_MAPPED",
        "DEFAULT_STACK_ADDR": "_CORE_EMU_DEFAULT_STACK_ADDR",
        "DEFAULT_STACK_SIZE": "_CORE_EMU_DEFAULT_STACK_SIZE",
        "DEFAULT_HEAP_ADDR": "_CORE_EMU_DEFAULT_HEAP_ADDR",
        "EMU_RETURN_SENTINEL": "_CORE_EMU_RETURN_SENTINEL",
        "SUPPORTED_ARCHS": "_CORE_EMU_SUPPORTED_ARCHS",
        "_HEX_EA_RE": "_CORE_EMU_HEX_EA_RE",
        "_NON_IMAGE_SPACES": "_CORE_EMU_NON_IMAGE_SPACES",
        "parse_emu_ea": "_core_emu_parse_ea",
        "normalize_arch": "_core_emu_normalize_arch",
        "calling_convention_for": "_core_emu_calling_convention_for",
        "encode_word_arg": "_core_emu_encode_word_arg",
        "stack_arg_offset": "_core_emu_stack_arg_offset",
        "infer_os_hint": "_core_emu_infer_os_hint",
        "_decode_hex_blob": "_core_emu_decode_hex_blob",
        "validate_emu_request": "_core_emu_validate_request",
        "extract_readable_strings": "_core_emu_extract_readable_strings",
        "summarize_emu_result": "_core_emu_summarize_result",
    },
    "ghydra/core/deep_triage.py": {
        "MAX_TRIAGE_ITEMS": "_CORE_TRIAGE_MAX_ITEMS",
        "MAX_EXTRACT_FILES": "_CORE_TRIAGE_MAX_EXTRACT_FILES",
        "DEFAULT_TRIAGE_TIMEOUT": "_CORE_TRIAGE_DEFAULT_TIMEOUT",
        "MAX_TRIAGE_TIMEOUT": "_CORE_TRIAGE_MAX_TIMEOUT",
        "_UNSAFE_REL_DRIVE_RE": "_CORE_TRIAGE_UNSAFE_DRIVE_RE",
        "_ELF_MACHINE_MAP": "_CORE_TRIAGE_ELF_MACHINE_MAP",
        "_PE_MACHINE_MAP": "_CORE_TRIAGE_PE_MACHINE_MAP",
        "_MACHO_CPU_MAP": "_CORE_TRIAGE_MACHO_CPU_MAP",
        "extract_digest": "_core_triage_extract_digest",
        "is_safe_relative_entry": "_core_triage_is_safe_rel",
        "_u16": "_core_triage_u16",
        "_u32": "_core_triage_u32",
        "_u64": "_core_triage_u64",
        "sniff_executable_format": "_core_triage_sniff_format",
        "_parse_elf_header": "_core_triage_parse_elf",
        "_parse_pe_header": "_core_triage_parse_pe",
        "_parse_macho_header": "_core_triage_parse_macho",
        "parse_basic_binary_header": "_core_triage_parse_basic_header",
        "normalize_lief_layout": "_core_triage_normalize_layout",
        "_extract_capa_match_count": "_core_triage_capa_match_count",
        "_extract_capa_addresses": "_core_triage_capa_addresses",
        "normalize_capa_report": "_core_triage_normalize_capa",
        "_collect_floss_bucket": "_core_triage_collect_floss_bucket",
        "normalize_floss_report": "_core_triage_normalize_floss",
        "classify_extracted_tree": "_core_triage_classify_tree",
    },
}


def _rename(node: ast.AST, renames: dict[str, str]) -> None:
    """Rename the module's public names in place, and drop the annotations.

    The annotations are dropped so the generated block needs no extra imports;
    they are documentation, and the core modules keep them.
    """
    for child in ast.walk(node):
        if isinstance(child, ast.ClassDef):
            child.name = renames.get(child.name, child.name)
            child.bases = [ast.Name(id=renames[base.id], ctx=ast.Load())
                           if isinstance(base, ast.Name) and base.id in renames
                           else base for base in child.bases]
        elif isinstance(child, ast.FunctionDef):
            child.name = renames.get(child.name, child.name)
            child.returns = None
            for argument in list(child.args.args) + list(child.args.kwonlyargs):
                argument.annotation = None
            if child.args.vararg is not None:
                child.args.vararg.annotation = None
            if child.args.kwarg is not None:
                child.args.kwarg.annotation = None
        elif isinstance(child, ast.Assign):
            for target in child.targets:
                if isinstance(target, ast.Name) and target.id in renames:
                    target.id = renames[target.id]
        elif isinstance(child, ast.Name) and child.id in renames:
            child.id = renames[child.id]


def _source_of(module_path: str) -> str:
    """The body of a core module, renamed and unparsed.

    ``module_path`` is the workspace-relative path, which is also the key of
    ``CORE_RENAMES``; the join happens here so the two can never disagree.
    """
    with open(os.path.join(ROOT, module_path), encoding="utf-8") as handle:
        text = handle.read()
    tree = ast.parse(text)
    renames = CORE_RENAMES.get(module_path, {})
    body = []
    for node in tree.body:
        # Imports and the module docstring stay in the core module: the bridge
        # already imports json and hashlib, and its docstring is its own.
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Expr)):
            continue
        _rename(node, renames)
        body.append(node)
    return "\n\n".join(ast.unparse(node) for node in body)


def _imported_names(module_path: str) -> set[str]:
    """The names a module imports (stripped from the generated block)."""
    with open(os.path.join(ROOT, module_path), encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names.add(alias.asname or alias.name)
    return names


def _bridge_imports() -> set[str]:
    """The names the bridge itself imports at module level.

    A generated body may use those: the region is spliced into the bridge, which
    already has `json`, `hashlib`, `re` and friends. Only an import the bridge
    lacks is a real error.
    """
    cached = getattr(_bridge_imports, "_cached", None)
    if cached is not None:
        return cached
    with open(BRIDGE, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names.add(alias.asname or alias.name)
    _bridge_imports._cached = names
    return names


def _unresolved_imports(module_path: str, source: str) -> set[str]:
    """Imported names the generated body still uses, and the bridge lacks."""
    renames = CORE_RENAMES.get(module_path, {})
    available = _bridge_imports()
    imported = _imported_names(module_path)
    used = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in imported and node.id not in renames and node.id not in available:
                used.add(node.id)
    return used


def _region(module_path: str) -> str:
    relative = module_path
    function_source = _source_of(module_path)
    unresolved = _unresolved_imports(module_path, function_source)
    if unresolved:
        names = ", ".join(sorted(unresolved))
        raise SystemExit(
            f"{module_path}: the generated body uses imported name(s) {names}, "
            f"which are stripped from the region. Add them to CORE_RENAMES "
            f"[{module_path!r}] mapping each to the bridge's generated copy.")
    module_digest = hashlib.sha256(
        function_source.encode("utf-8")).hexdigest()[:16]
    return "\n".join([
        BEGIN.format(source=relative, digest=module_digest),
        function_source,
        END.format(source=relative),
    ])


def _bridge_text() -> str:
    with open(BRIDGE, encoding="utf-8") as handle:
        return handle.read()


def _splice(bridge: str, module_path: str, region: str) -> str:
    """Put the region where it belongs, replacing the previous copy."""
    begin = BEGIN.format(source=module_path, digest="").split(" (")[0]
    end = END.format(source=module_path)
    start = bridge.find(begin)
    if start < 0:
        # First generation: the block goes right after the imports, so every
        # helper that uses a generated name is defined later. (Inserting it near
        # the tool groups put the names after their users, which is a
        # NameError at import time.)
        anchor = "def safe_get("
        if anchor not in bridge:
            raise SystemExit(f"cannot find the insertion point in {BRIDGE}")
        return bridge.replace(anchor, region + "\n\n\n" + anchor, 1)
    finish = bridge.find(end, start)
    if finish < 0:
        raise SystemExit(f"the begin marker for {module_path} has no end marker")
    finish += len(end)
    return bridge[:start] + region + bridge[finish:]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="fail when a generated region is stale")
    arguments = parser.parse_args(argv)

    bridge = _bridge_text()
    original = bridge
    for module_path in CORE_MODULES:
        bridge = _splice(bridge, module_path, _region(module_path))

    if arguments.check:
        if bridge != original:
            print("stale: the bridge's generated core does not match the "
                  "core modules. Run: python scripts/gen_core.py", file=sys.stderr)
            return 1
        print(f"ok: {len(CORE_MODULES)} core module(s) are generated and current")
        return 0

    if bridge == original:
        print("ok: nothing to regenerate")
        return 0
    with open(BRIDGE, "w", encoding="utf-8", newline="") as handle:
        handle.write(bridge)
    print(f"wrote {len(CORE_MODULES)} core module(s) into bridge_mcp_hydra.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())