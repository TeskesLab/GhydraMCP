# Ghydra Utilities (`ghydra/utils`)

## Overview
Shared terminal output, pager selection, batch target parsing, and address/port/hex validators.

## Interface
<details>
<summary>Expand interface (11 items)</summary>

- __all__ re-exports page_output, should_page, parse_targets, MAX_BATCH_TARGETS, validate_address, normalize_hex_address, validate_port, validate_hex_bytes, rich_echo [__init__.py:__all__ re-exports page_output, should_page, parse_targets, MAX_BATCH_TARGETS, validate_address, normalize_hex_address, validate_port, validate_hex_bytes, rich_echo]
- rich_echo(message: str, err: bool = False, markup: bool = True) -> None [output.py:rich_echo]
- page_output(text: str, use_pager: bool = True) [pager.py:page_output]
- should_page(config, output_json: bool) -> bool [pager.py:should_page]
- MAX_BATCH_TARGETS = 200 [targets.py:MAX_BATCH_TARGETS]
- ghydra/utils/targets.py:parse_targets(text: str) -> List[str]
- truthy(value) -> bool [validators.py:truthy]
- validate_address(addr: str) -> str [validators.py:validate_address]
- normalize_hex_address(addr: str) -> str [validators.py:normalize_hex_address]
- validate_port(port: int) -> int [validators.py:validate_port]
- validate_hex_bytes(data: str) -> str [validators.py:validate_hex_bytes]

</details>

## Invariants
<details>
<summary>Expand invariants (10 items)</summary>

- [ghydra/utils/pager.py:page_output] Falls back to direct stdout printing when use_pager is False, sys.stdout.isatty() is False, no pager binary is found ($PAGER, less, more), shlex.split(pager) is empty, or IOError/OSError/KeyboardInterrupt occurs
- [ghydra/utils/pager.py:page_output] Never invokes a shell; splits $PAGER with shlex.split and launches subprocess.Popen without shell=True
- [ghydra/utils/pager.py:should_page] Always returns False when output_json is True; otherwise returns config.page_output
- [ghydra/utils/targets.py:MAX_BATCH_TARGETS] Capped at 200 targets per batch
- [ghydra/utils/targets.py:parse_targets] Accepts list/tuple, JSON array/string, or comma/semicolon-delimited text; strips items and drops empty entries; raises ValueError for non-list/non-string JSON values
- [ghydra/utils/validators.py:truthy] Returns True only for True, non-zero int/float, or case-insensitive trimmed strings in ('1', 'true', 'yes', 'on', 'enabled'); returns False for all other values
- [ghydra/utils/validators.py:validate_address] Rejects empty input and non-hex strings; strips leading '0x' or trailing 'h' (case-insensitive) and returns lowercase bare hex matching ^[0-9a-f]+$
- [ghydra/utils/validators.py:normalize_hex_address] Validates via validate_address and always returns a '0x'-prefixed lowercase hex string
- [ghydra/utils/validators.py:validate_port] Requires isinstance(port, int) and 1 <= port <= 65535; raises ValueError otherwise
- [ghydra/utils/validators.py:validate_hex_bytes] Rejects empty input, strips spaces and '0x' prefixes, lowercases, requires ^[0-9a-f]+$, and enforces an even character count (full bytes)

</details>

## Side Effects
- [ghydra/utils/output.py:rich_echo] Writes formatted text to sys.stdout (or sys.stderr when err=True) via Rich Console
- [ghydra/utils/pager.py:page_output] Reads os.environ ('PAGER', 'LESS'), searches PATH via shutil.which('less'/'more'), spawns a pager subprocess with stdin pipe (setting LESS='-RFX' in child env if 'less' is in pager and 'LESS' is unset), or prints directly to stdout

## Verification
- Run: `python3 run_tests.py --no-ghidra`
