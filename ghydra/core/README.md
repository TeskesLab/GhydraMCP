# Ghydra Core (`ghydra/core`)

## Overview
Pure-Python domain logic (generated into the MCP bridge via `scripts/gen_core.py`) covering analysis, BSim comparison, evidence, fleet, missions, runbooks, taint, tasks, telemetry, Frida tracing/diffing, micro-emulator validation/decoding, and deep triage normalization.

## Interface
<details>
<summary>Expand interface (97 items)</summary>

- [ghydra/core/bsim_compare.py:BSimComparisonError] Exception (ValueError subclass) with `.code` (default 'BSIM_COMPARISON_INVALID')
- [ghydra/core/bsim_compare.py:compare_match] compare_match(selection, target, reference) -> Dict[str, Any] non-mutating BSim comparison report
- [ghydra/core/bsim_compare.py:render_comparison] render_comparison(result) -> str human-readable comparison renderer
- [ghydra/core/cache.py:CACHE_VERSION] Constant CACHE_VERSION = 1
- [ghydra/core/cache.py:IDENTITY_FIELDS] Constant tuple ('programId', 'path', 'executablePath', 'language', 'languageId', 'imageBase', 'creationDate')
- [ghydra/core/cache.py:STATISTIC_FIELDS] Constant tuple ('functionCount', 'symbolCount', 'memoryBlockCount')
- [ghydra/core/cache.py:FINGERPRINT_FIELDS] Mapping tuple from normalized fingerprint names ('name', 'executable_path', 'image_base', 'language', 'compiler') to /program source keys
- [ghydra/core/cache.py:fingerprint_from_program] fingerprint_from_program(program) -> Dict[str, Any]
- [ghydra/core/cache.py:identity_from_program] identity_from_program(program) -> Dict[str, Any]
- [ghydra/core/cache.py:cache_key] cache_key(identity, kind, request) -> str SHA-256 cache digest
- [ghydra/core/capabilities.py:CAPABILITY_RULES] Tuple of 10 ATT&CK rules (T1055, T1057, T1082, T1105, T1071, T1486, T1497, T1113, T1547, T1027)
- [ghydra/core/capabilities.py:build_capability_report] build_capability_report(program, imports, strings, include_strings=True) -> dict
- [ghydra/core/contextpack.py:TEMPLATES] Regex dict for 'what_it_does', 'data_origin', 'what_changed'
- [ghydra/core/contextpack.py:classify_question] classify_question(question) -> str
- [ghydra/core/contextpack.py:estimate_tokens] estimate_tokens(text) -> int
- [ghydra/core/contextpack.py:build_context_pack] build_context_pack(question, template, program, sections, budget_tokens=4000) -> dict
- [ghydra/core/diff.py:PROGRAM_FIELDS] Tuple of program field names derived from FINGERPRINT_FIELDS
- [ghydra/core/diff.py:name_set] name_set(values) -> Set[str]
- [ghydra/core/diff.py:diff_names] diff_names(before, after) -> Dict[str, Any]
- [ghydra/core/diff.py:diff_snapshots] diff_snapshots(a, b) -> Dict[str, Any]
- [ghydra/core/digest.py:VOLATILE_KEYS] Constant tuple ('id', 'timestamp', 'instance', '_links', 'api_links')
- [ghydra/core/digest.py:canonical] canonical(value) -> str
- [ghydra/core/digest.py:digest] digest(value) -> str
- [ghydra/core/digest.py:stable_result] stable_result(value, volatile=VOLATILE_KEYS) -> Any
- [ghydra/core/fleet.py:KINDS] Tuple of supported fleet query kinds ('overview', 'has_function', 'has_import', 'has_string', 'xrefs_to')
- [ghydra/core/fleet.py:IDENTITY_FIELDS] Ordered tuple ('programId', 'path', 'executablePath', 'imageBase') used to identify a program
- [ghydra/core/fleet.py:program_identity_of] program_identity_of(program: Any) -> str
- [ghydra/core/fleet.py:merge_answers] merge_answers(seen: List[Dict[str, Any]], kind: str, target: Optional[str], unreachable: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]
- [ghydra/core/hints.py:HINT_PATTERNS] Dict mapping 'source', 'sink', 'address', 'function' to regex patterns
- [ghydra/core/hints.py:parse_goal] parse_goal(goal: Any) -> Dict[str, str]
- [ghydra/core/ida_sync.py:SYNC_DIRECTIONS] Tuple of supported bidirectional IDA/Ghidra sync directions ('ghidra-to-ida', 'ida-to-ghidra')
- [ghydra/core/ida_sync.py:MAX_EXPORT_STEM_LEN] Constant MAX_EXPORT_STEM_LEN = 120 bounding exported .c/.asm filename stems
- [ghydra/core/ida_sync.py:WINDOWS_RESERVED_STEMS] Tuple of Windows DOS device basenames prefixed with fn_ during export stem sanitization
- [ghydra/core/ida_sync.py:IDALIB_EXPORT_SCRIPT] Standalone idalib worker script embedded in the bridge by gen_core.py
- [ghydra/core/ida_sync.py:is_generic_name] is_generic_name(name: Any) -> bool detecting placeholder FUN_/sub_/LAB_/loc_/j_sub_/nullsub_ symbols
- [ghydra/core/ida_sync.py:safe_function_slug] safe_function_slug(name: str, addr: str = "", max_len: int = MAX_EXPORT_STEM_LEN) -> str sanitizing and bounding filename stems
- [ghydra/core/ida_sync.py:allocate_unique_slug] allocate_unique_slug(name: str, addr: str, seen_slugs: set, max_len: int = MAX_EXPORT_STEM_LEN) -> str allocating case-insensitively unique bounded stems
- [ghydra/core/ida_sync.py:parse_ea] parse_ea(value: Any) -> Optional[int]
- [ghydra/core/ida_sync.py:is_valid_md5] is_valid_md5(value: Any) -> str validating 32-hex non-zero MD5 digests
- [ghydra/core/ida_sync.py:normalize_binary_path] normalize_binary_path(path: Any) -> str cross-platform executable path normalizer
- [ghydra/core/ida_sync.py:format_endpoint_url] format_endpoint_url(host: str, port: int, *, scheme: str = "http", path: str = "/mcp") -> str building URLs with bracketed IPv6 literals
- [ghydra/core/ida_sync.py:verify_binary_identity] verify_binary_identity(ghidra_info, ida_metadata, ida_health=None) -> Dict[str, Any] validates MD5/SHA-256 or full normalized paths
- [ghydra/core/ida_sync.py:render_export_readme] render_export_readme(source_binary, md5, backend, records, failed) -> str formats export README markdown
- [ghydra/core/ida_sync.py:tally_ida_mutations] tally_ida_mutations(kind, payload, expected, *, truncated=False) -> Tuple[List[Dict[str, Any]], int, int] counts per-item applied/failed IDA edits
- [ghydra/core/ida_sync.py:matched_pairs] matched_pairs(ghidra_functions, ida_functions, ghidra_base, ida_base) -> List[Dict[str, Any]] RVA-aligned function pairs
- [ghydra/core/ida_sync.py:extract_disasm_entry_comment] extract_disasm_entry_comment(payload) -> str extracts entry comments from disasm responses
- [ghydra/core/ida_sync.py:next_disasm_offset] next_disasm_offset(payload, current_offset) -> Optional[int] follows disasm cursor pagination
- [ghydra/core/ida_sync.py:cursor_incomplete] cursor_incomplete(payload, current_offset) -> bool detects cancelled, done=False, or stalled pagination cursors
- [ghydra/core/ida_sync.py:disasm_comment_hydration_incomplete] disasm_comment_hydration_incomplete(payload) -> bool rejects truncated, error, cancelled, or empty disasm hydration replies
- [ghydra/core/ida_sync.py:normalize_page_payload] normalize_page_payload(payload, *, item_key='data') -> Dict[str, Any] normalizes direct-page, list-of-pages, result-wrapped, and flat row payloads
- [ghydra/core/ida_sync.py:export_session_matches] export_session_matches(state, *, idb_path="", image_base=None) -> bool scoping export reuse to active IDB path and image base (including custom address space)
- [ghydra/core/ida_sync.py:export_covers] export_covers(state, functions, *, max_functions=None, include_disasm=False) -> bool checks export cache coverage
- [ghydra/core/ida_sync.py:select_filtered_functions] select_filtered_functions(candidates, wanted, limit) -> List[Dict[str, Any]] resolves exact targets before unambiguous case-insensitive fallbacks
- [ghydra/core/ida_sync.py:resolve_export_record] resolve_export_record(records, query) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]] resolves exact names/addresses before unambiguous case-insensitive fallbacks
- [ghydra/core/ida_sync.py:plan_sync] plan_sync(direction, ghidra_functions, ida_functions, ghidra_base, ida_base, *, include_comments=True, include_signatures=False, overwrite_named=False) -> Dict[str, Any]
- [ghydra/core/mission.py:MISSION_VERSION] Version integer constant (1) and defaults DEFAULT_CALLS (60), DEFAULT_TOKENS (200_000), DEFAULT_SECONDS (900)
- [ghydra/core/mission.py:ERROR_NO_PROGRAM] Error code constants ERROR_NO_PROGRAM, ERROR_BUDGET, ERROR_BAD_FILE and status constants STATUS_OPEN, STATUS_VERIFIED, STATUS_UNVERIFIED, STATUS_UNKNOWN
- [ghydra/core/mission.py:tokens_of] tokens_of(payload: Any) -> int
- [ghydra/core/mission.py:budget_exhausted] budget_exhausted(calls: int, max_calls: int, tokens: int, max_tokens: int, elapsed: float, max_seconds: Optional[int] = None) -> Optional[str]
- [ghydra/core/mission.py:budget_row] budget_row(calls: int, max_calls: int, tokens: int, max_tokens: int, seconds: float, max_seconds: Optional[int] = None) -> Dict[str, Any]
- [ghydra/core/mission.py:dossier] dossier(goal: str, mission_id: str, program: Dict[str, Any], hints: Dict[str, Any], budget: Dict[str, Any], failed: Optional[str], skipped: List[str], findings: List[Dict[str, Any]], verification: Optional[Dict[str, Any]] = None) -> str
- [ghydra/core/raw_import.py:normalize_raw_import] normalize_raw_import(raw: bool = False, language_id: str | None = None, image_base: str | None = None, compiler_spec: str | None = None) -> dict
- [ghydra/core/raw_import.py:raw_import_arguments] raw_import_arguments(options: dict) -> list
- [ghydra/core/runbook.py:RUNBOOK_METHODS] Allowed HTTP methods tuple ('GET', 'POST', 'PATCH', 'PUT', 'DELETE')
- [ghydra/core/runbook.py:BadSteps] Exception subclass of ValueError raised when steps document has no usable non-empty list
- [ghydra/core/runbook.py:BadEntry] Exception subclass of ValueError raised when an individual runbook step is invalid
- [ghydra/core/runbook.py:validate_steps] validate_steps(data: Any) -> List[Dict[str, Any]]
- [ghydra/core/taint.py:PAGE_LIMIT] Constants PAGE_LIMIT (1000), MAX_PAGES (5), CALL_OPCODES ({7, 8}), CONFIDENCE_DIRECT ('direct'), CONFIDENCE_REACHABLE ('reachable'), DISCLAIMER
- [ghydra/core/taint.py:looks_like_address] looks_like_address(text: Any) -> bool
- [ghydra/core/taint.py:result_of] result_of(envelope: Any) -> Any
- [ghydra/core/taint.py:site_for] site_for(calls: List[Dict[str, Any]], wanted: str, wanted_name: str) -> Optional[str]
- [ghydra/core/taint.py:address_key] address_key(address: str) -> tuple
- [ghydra/core/taint.py:summarize] summarize(report: Dict[str, Any]) -> Dict[str, Any]
- [ghydra/core/telemetry.py:MAX_BYTES] Constants MAX_BYTES (1_000_000), KEEP_LINES (2000), INSPECTION_TOOLS, LISTING_TOOLS
- [ghydra/core/telemetry.py:filter_recent] filter_recent(entries: List[Dict[str, Any]], days: int, now: Optional[float] = None) -> List[Dict[str, Any]]
- [ghydra/core/telemetry.py:recommendations] recommendations(entries: List[Dict[str, Any]]) -> List[str]
- [ghydra/core/telemetry.py:summarize] summarize(entries: List[Dict[str, Any]], days: int = 7, path: str = "") -> Dict[str, Any]
- [ghydra/core/frida_trace.py:MAX_CAPTURE_EVENTS] Constants MAX_CAPTURE_EVENTS (5000), MAX_HOOKS (64), MAX_DURATION_SEC (120.0), VALID_ARG_TYPES
- [ghydra/core/frida_trace.py:validate_capture_id] validate_capture_id(capture_id: str) -> str, capture_digest(target: str, scenario: str = '') -> str, parse_frida_ea(value: Any) -> Optional[int]
- [ghydra/core/frida_trace.py:normalize_hook_specs] normalize_hook_specs(...) -> List[Dict[str, Any]]
- [ghydra/core/frida_trace.py:build_capture_agent_js] build_capture_agent_js(...) -> str generating instrumented Frida hook/Stalker JS agent
- [ghydra/core/frida_trace.py:summarize_capture] summarize_capture(capture: Dict[str, Any]) -> Dict[str, Any]
- [ghydra/core/frida_trace.py:compare_process_captures] compare_process_captures(capture_a, capture_b) -> Dict[str, Any]
- [ghydra/core/frida_trace.py:correlate_capture_with_static] correlate_capture_with_static(capture, ghidra_image_base, ghidra_functions=None, *, program_name="", executable_path="") -> Dict[str, Any]
- [ghydra/core/emu_core.py:MAX_EMU_STEPS] Constants MAX_EMU_STEPS (100_000), MAX_EMU_TIMEOUT_SEC (10.0), MAX_EMU_CODE_BYTES (1_048_576), SUPPORTED_ARCHS
- [ghydra/core/emu_core.py:parse_emu_ea] parse_emu_ea(value: Any) -> Optional[int]
- [ghydra/core/emu_core.py:normalize_arch] normalize_arch(raw_arch: str) -> Dict[str, Any]
- [ghydra/core/emu_core.py:calling_convention_for] calling_convention_for(arch: str, os_hint: str = '') -> Dict[str, Any]
- [ghydra/core/emu_core.py:encode_word_arg] encode_word_arg(val: int, bits: int) -> int validating signed/unsigned bit-width bounds and encoding as unsigned two's-complement word
- [ghydra/core/emu_core.py:stack_arg_offset] stack_arg_offset(slot: int, cc: Dict[str, Any], arch: str, ptr_size: int) -> int and infer_os_hint(program_info: Any, function_info: Any = None) -> str
- [ghydra/core/emu_core.py:validate_emu_request] validate_emu_request(...) -> Dict[str, Any]
- [ghydra/core/emu_core.py:extract_readable_strings] extract_readable_strings(...) -> List[Dict[str, Any]]
- [ghydra/core/emu_core.py:summarize_emu_result] summarize_emu_result(result: Dict[str, Any]) -> Dict[str, Any]
- [ghydra/core/deep_triage.py:MAX_TRIAGE_ITEMS] Constants MAX_TRIAGE_ITEMS (500), MAX_EXTRACT_FILES (2000), DEFAULT_TRIAGE_TIMEOUT (120.0), MAX_TRIAGE_TIMEOUT (600.0)
- [ghydra/core/deep_triage.py:is_safe_relative_entry] is_safe_relative_entry(rel: Any) -> bool and sniff_executable_format(head_bytes: bytes) -> str
- [ghydra/core/deep_triage.py:parse_basic_binary_header] parse_basic_binary_header(head_bytes: bytes, file_size: int = 0) -> Dict[str, Any] and normalize_lief_layout(raw: Dict[str, Any]) -> Dict[str, Any]
- [ghydra/core/deep_triage.py:normalize_capa_report] normalize_capa_report(raw: Any, *, max_items: int = 200) -> Dict[str, Any] and normalize_floss_report(raw: Any, *, max_strings: int = 500) -> Dict[str, Any]
- [ghydra/core/deep_triage.py:classify_extracted_tree] classify_extracted_tree(entries: List[Dict[str, Any]], *, max_files: int = 2000) -> Dict[str, Any]

</details>

## Invariants
<details>
<summary>Expand invariants (38 items)</summary>

- [ghydra/core/__init__.py:module] Core package modules must remain pure functions with no I/O, network calls, or caller-managed global state so scripts/gen_core.py can embed copies in bridge_mcp_hydra.py
- [ghydra/core/bsim_compare.py:compare_match] Raises BSimComparisonError('BSIM_COMPARISON_INVALID') unless selection/target/reference are dicts containing dict selection.match, selection.target, reference.snapshot, and dict program/function on both target and snapshot
- [ghydra/core/bsim_compare.py:compare_match,_bsim_md5,_bsim_address,_bsim_same_address] Raises BSimComparisonError('BSIM_IDENTITY_MISMATCH') unless match_id is non-empty str matching selection, reference, and selection.match; reference.identity_verified is True; 32-hex MD5s match on reference and target; target/reference function addresses match in offset and compatible space; and target.modification and selection.target.modification are equal non-bool ints
- [ghydra/core/bsim_compare.py:compare_match,_bsim_status] compare_match always returns applied=False and identity_verified=True on success; _bsim_status sets equal=None when complete is False; overall complete is True only when code, signature, types, and instructions are all complete
- [ghydra/core/bsim_compare.py:_bsim_type_evidence,_bsim_type_inventory,_bsim_compare_type] Type graph bounds: _bsim_type_evidence caps reachable types at <256; _bsim_type_inventory caps visited nodes at <256 and depth <=16, records cycles, and requires types_complete is True with no missing nodes/members; _bsim_compare_type caps depth <=16 and seen pairs <65536
- [ghydra/core/bsim_compare.py:_bsim_instructions,_BSIM_INSTRUCTION_LIMIT] Caps instruction rows at _BSIM_INSTRUCTION_LIMIT=1000, validates row field types/bounds (address<=512, mnemonic<=256, <=64 operands each <=4096, operand_types matching operands length as 32-bit signed ints, 0<length<=4096, uppercase hex bytes of length*2, row string sum<=16384), and checks decoded_bytes==sum(length) and body_bytes==decoded_bytes
- [ghydra/core/bsim_compare.py:_bsim_compare_instructions] Aligns instructions only when language_a and language_b are equal non-empty strings (else 'not_comparable' on mismatch or 'incomplete'); unmatched rows become 'unknown' when the opposing side's evidence is incomplete
- [ghydra/core/cache.py:fingerprint_from_program,identity_from_program,cache_key] Non-dict program inputs return {}; fields with value None are omitted; cache_key hashes {'version': CACHE_VERSION, 'kind': kind, 'program': identity, 'request': request} via digest()
- [ghydra/core/capabilities.py:_items,_evidence,build_capability_report] Non-success or non-list envelopes yield []; failed envelopes (success is False) are listed in failures; evidence uses case-insensitive substring matching deduplicated by (kind, text) with name truncated to 120 chars and max 6 evidence items per rule; rules require score = 2*import_hits + string_hits >= 2 and sort by (-score, id) with confidence high (>=6), medium (>=3), or low (2)
- [ghydra/core/contextpack.py:classify_question,estimate_tokens,build_context_pack,_CHAR_PER_TOKEN] classify_question defaults to 'overview'; estimate_tokens uses max(1, len(text)//4); build_context_pack clamps budget_tokens >= 200, never drops sections[0] (truncating on last newline within room*4 chars if needed), drops later sections exceeding budget, and deduplicates citations in order
- [ghydra/core/diff.py:name_set,_section_diff,diff_snapshots] name_set drops falsy/empty strings; diff_snapshots keys functions by non-empty address (different name at same address becomes 'renamed'); _section_diff moves uncertain diffs to added_not_seen/removed_not_seen when the opposing listing is incomplete; changed excludes *_not_seen entries
- [ghydra/core/digest.py:canonical,digest,stable_result] canonical uses JSON with ensure_ascii=False, sort_keys=True, separators=(',', ':'), default=str; digest returns UTF-8 SHA-256 hex; stable_result unwraps dict['result'] if present and strips volatile keys only when payload is a dict
- [ghydra/core/fleet.py:program_identity_of] Returns the first non-blank stripped string among IDENTITY_FIELDS in a dict, or '' if non-dict or none found
- [ghydra/core/fleet.py:merge_answers] Skips entries without truthy identity; groups by identity preserving first-seen order; records disagreements when subsequent ports for the same identity differ on answer.get('present'); result['ok'] is True only when both partial and unreachable are empty
- [ghydra/core/hints.py:parse_goal] Performs case-insensitive first-match regex extraction per key in HINT_PATTERNS without raising on None/non-string inputs
- [ghydra/core/ida_sync.py:plan_sync] Aligns Ghidra and IDA functions by RVA (address - base), skips external/overlay/non-image spaces and colliding RVAs via parse_ea_with_space(), validates direction in SYNC_DIRECTIONS and numeric base addresses, skips generic source placeholders, optionally syncs C signatures when include_signatures=True, records non-generic destination mismatches and unhydrated destination annotations (when overwrite_named=False) as conflicts without planning writes, and never performs I/O
- [ghydra/core/ida_sync.py:export_covers] Requires c_complete not be False, requires include_disasm coverage when requested, checks exact case-sensitive name or address subset inclusion when filtered, and checks complete flag or (max_functions >= requested limit and functions >= requested limit) when unfiltered
- [ghydra/core/ida_sync.py:verify_binary_identity] Compares valid non-zero MD5/SHA-256 first and otherwise compares full normalized absolute paths (no bare filename fallback) via normalize_binary_path(), returning image bases plus base spaces or rejecting mismatches with IDA_NOT_SAME_BINARY
- [ghydra/core/ida_sync.py:tally_ida_mutations] Counts actual per-item error/ok entries (including nested result.data wrappers) and reconciles summary.ok/summary.failed unconditionally (preserving ok=0); when truncated=True, unverified outcomes are treated as failed rather than assuming full-batch success on RPC 200
- [ghydra/core/ida_sync.py:disasm_comment_hydration_incomplete,normalize_page_payload] disasm_comment_hydration_incomplete returns True unless payload is a non-truncated, error-free, non-cancelled dict with an explicit comment or non-empty valid lines; normalize_page_payload normalizes page dicts, result wrappers (including error), and flat record lists without double-unwrapping row dicts or mistaking nullable fields for page envelopes
- [ghydra/core/mission.py:tokens_of] Estimates tokens as max(1, len(text) // 4) so non-None/empty payloads never count as 0 tokens
- [ghydra/core/mission.py:budget_exhausted] Checks limits strictly in order: calls >= max_calls, tokens >= max_tokens, then elapsed >= max_seconds (when max_seconds is not None)
- [ghydra/core/mission.py:budget_row] Includes 'max_seconds' in the returned dict only when max_seconds is not None; rounds 'seconds' to 1 decimal place
- [ghydra/core/mission.py:dossier] Truncates finding detail to 2000 characters with an explicit truncation notice rather than silently cutting; avoids claiming verification when verification['checked'] is falsy and avoids claiming nothing undetermined when failed is truthy
- [ghydra/core/raw_import.py:normalize_raw_import] Requires type(raw) is bool; when raw=False all optional args must be None and returns {}; when raw=True requires 4-part colon-delimited language_id (with positive integer bits in part 3), no leading '-', no control chars or non-space whitespace, optional compiler_spec, and unsigned decimal or 0x/0X hex image_base fitting in 64 bits (<= 0xffffffffffffffff)
- [ghydra/core/raw_import.py:raw_import_arguments] Always appends '-preScript GhydraRawImport.java <image_base>' when raw options are non-empty, and includes '-cspec' only when compiler_spec is non-empty
- [ghydra/core/runbook.py:validate_steps] Accepts either a non-empty list or a dict with a non-empty 'steps' list (else BadSteps); every item must be a dict with non-blank string 'endpoint' and uppercased method defaulting to 'GET' in RUNBOOK_METHODS (else BadEntry)
- [ghydra/core/taint.py:looks_like_address] Strips optional '0x'/'0X' prefix and returns True iff remaining string is non-empty and consists solely of hex digits
- [ghydra/core/taint.py:result_of] Returns envelope.get('result') only when envelope is a dict with truthy 'success', else None
- [ghydra/core/taint.py:address_key] Maps parseable hex addresses to (0, int_val) and unparseable values to (1, 0) so unparseable addresses sort last without TypeError
- [ghydra/core/taint.py:summarize] Sets 'found' to True only when direct > 0 or reachable > 0 ('weak' hypotheses alone do not set found=True)
- [ghydra/core/telemetry.py:filter_recent] Clamps days window to at least 1 day (max(1, int(days)) * 86400) before cutoff comparison
- [ghydra/core/telemetry.py:recommendations] Emits at most 5 recommendations; triggers composed-tool suggestions at >= 4 calls (inspection, listing, functions_decompile) and slow-tool warnings for successful calls >= 500 ms (top 3 slowest)
- [ghydra/core/telemetry.py:summarize] Returns at most the top 25 tools sorted by descending call count and sets report['message'] when entries is empty
- [ghydra/core/frida_trace.py:correlate_capture_with_static,build_capture_agent_js] build_capture_agent_js resolves the owning module via Process.findModuleByAddress(addr) first (falling back to h.module) and derives rva from mObj.base when unset, tagging _ghydraCall and hook_ready with module identity; correlate_capture_with_static scopes events and Stalker coverage_rvas to program_name/executable_path (reporting skipped_other_modules and skipped_modules), preserves runtime_module_base fallback for unambiguous unscoped single-module captures while blocking it for unrelated modules or multi-module/ambiguous captures, and groups slots by (static_ea, module)
- [ghydra/core/emu_core.py:encode_word_arg,validate_emu_request] encode_word_arg rejects booleans/non-ints and non-positive bits, enforces -(1 << (bits - 1)) <= val <= (1 << bits) - 1 (raising ValueError when out of range), and returns val & ((1 << bits) - 1); validate_emu_request validates integer args against arch['bits']
- [ghydra/core/emu_core.py:calling_convention_for,stack_arg_offset] All supported architectures (including riscv32/riscv64) set stack_args=True so spilled arguments beyond register slots write at stack_arg_offset ([sp + 0] for link-register ABIs, past the return sentinel and shadow_space for stack-return ABIs)
- [ghydra/core/deep_triage.py:sniff_executable_format,_parse_elf_header,normalize_lief_layout] sniff_executable_format distinguishes big-endian 0xCAFEBABE Java class headers (45 <= major <= 100 -> 'class') from Mach-O fat binaries; _parse_elf_header derives ELF image_base from minimum PT_LOAD (p_vaddr - p_offset), using '0x0' only for ET_DYN without PT_LOAD and '' otherwise; normalize_lief_layout preserves unknown '' bases without fabricating '0x0'

</details>

## Side Effects
- None

## Verification
- Run: `python3 run_tests.py --core`
