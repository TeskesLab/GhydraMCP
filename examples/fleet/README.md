# Fleet Example (`examples/fleet`)

## Overview
Demonstrates multi-binary headless analysis across two Ghidra instances using the `ghydra fleet` CLI workflow.

## Interface
- Script CLI accepting positional arguments <binary-a> and <binary-b> (exits 2 if either is empty) [examples/fleet/fleet.sh:FIRST,SECOND]
- Environment overrides GHYDRA_EXAMPLE_PORT_A (default 8194) and GHYDRA_EXAMPLE_PORT_B (default 8195) [examples/fleet/fleet.sh:PORT_A,PORT_B]
- cleanup() shell function registered via trap EXIT [examples/fleet/fleet.sh:cleanup]

## Invariants
- Shell strict mode enabled via set -euo pipefail [examples/fleet/fleet.sh:11]
- Requires non-empty FIRST and SECOND positional arguments or exits with status 2 [examples/fleet/fleet.sh:13-19]

## Side Effects
- Starts two headless Ghidra instances via ghydra headless start on PORT_A and PORT_B [examples/fleet/fleet.sh:25-26]
- Stops both headless Ghidra instances on EXIT via ghydra headless stop in cleanup() [examples/fleet/fleet.sh:cleanup]
- Runs ghydra fleet overview, ghydra fleet has-import CreateFileW, and ghydra fleet xrefs-to strlen against PORT_A,PORT_B, plus ghydra fleet overview against PORT_A,9999 [examples/fleet/fleet.sh:37,41,45,50]
- Prints usage errors to stderr and section headers to stdout [examples/fleet/fleet.sh:16-17,24,29,36,40,44,48-49]

## Verification
- Run: `bash examples/fleet/fleet.sh <binary-a> <binary-b>  # or python3 run_tests.py --examples`
