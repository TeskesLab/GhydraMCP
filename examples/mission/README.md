# Mission Example (`examples/mission`)

## Overview
Demonstrates bounded goal-driven headless binary investigation producing a verified Markdown dossier.

## Interface
- CLI script examples/mission/mission.sh <binary> [goal]: positional $1 BINARY (required, exits 2 if empty) and $2 GOAL (default "does data from recv reach system?") [examples/mission/mission.sh:BINARY,GOAL]
- Env var GHYDRA_EXAMPLE_PORT (defaults to 8193) [examples/mission/mission.sh:PORT]
- cleanup(): shell function trapped on EXIT to stop the headless Ghidra run [examples/mission/mission.sh:cleanup]
- Invokes CLI commands: ghydra headless start, ghydra mission start (--max-calls 40 --max-tokens 60000 --output), and ghydra headless stop [examples/mission/mission.sh:L26,L32,L41-42]
- Exit status: 2 on missing binary arg; otherwise propagates ghydra mission start exit code (0=verified, 1=unverified conclusion, other=mission failure) [examples/mission/mission.sh:L17-21,L43,L49-54]

## Invariants
- Runs with set -euo pipefail, suspending errexit (set +e / set -e) only around ghydra mission start to capture STATUS [examples/mission/mission.sh:L12,L40-44]
- trap cleanup EXIT guarantees ghydra headless stop --port "$PORT" || true runs after ghydra headless start succeeds [examples/mission/mission.sh:L26,L30-34]
- Hard mission budget is fixed at --max-calls 40 and --max-tokens 60000 [examples/mission/mission.sh:L41]

## Side Effects
- Starts and stops a ghydra headless analyzer process on PORT for BINARY [examples/mission/mission.sh:L26,L30-34]
- Executes ghydra mission start and writes dossier output to $(dirname "$0")/dossier.md [examples/mission/mission.sh:L41-42]
- Writes status banners to stdout and usage diagnostics to stderr [examples/mission/mission.sh:L18-19,L25,L31,L36-39,L46-52]

## Verification
- Run: `bash examples/mission/mission.sh <binary> [goal]  # or python3 run_tests.py --examples`
