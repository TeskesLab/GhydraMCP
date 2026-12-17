# Ghydra CLI

A command-line interface for GhydraMCP that provides access to Ghidra's reverse engineering capabilities via a standalone tool.

<!-- toc -->

- [`ghydra stats` — what the session actually did](#ghydra-stats-what-the-session-actually-did)
- [Overview](#overview)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Global Options](#global-options)
- [Agent / programmatic use](#agent-programmatic-use)
- [The cross-tool target workflow](#the-cross-tool-target-workflow)
- [The gateway: the workflow as MCP tools](#the-gateway-the-workflow-as-mcp-tools)
- [The combined MCP client configuration](#the-combined-mcp-client-configuration)
- [Configuration](#configuration)
- [Implemented Command Groups](#implemented-command-groups)
  - [Instances Commands](#instances-commands)
  - [Scripts Commands](#scripts-commands)
  - [Functions Commands](#functions-commands)
  - [Decompile, Patch and Review Commands](#decompile-patch-and-review-commands)
  - [The four composed commands](#the-four-composed-commands)
  - [Search Commands](#search-commands)
  - [Batch Commands](#batch-commands)
  - [Program Undo Commands](#program-undo-commands)
  - [Raw Image Commands](#raw-image-commands)
  - [Kuna Commands](#kuna-commands)
  - [IDA Pro Commands](#ida-pro-commands)
  - [Frida (`ghydra frida`)](#frida-ghydra-frida)
  - [Micro-Emulator (`ghydra emu`)](#micro-emulator-ghydra-emu)
  - [Deep Triage (`ghydra triage`)](#deep-triage-ghydra-triage)
- [x64dbg Commands](#x64dbg-commands)
  - [Doctor, Inspect, Evidence and Session Commands](#doctor-inspect-evidence-and-session-commands)
- [The other command groups](#the-other-command-groups)
  - [Headless Commands](#headless-commands)
  - [Report Commands](#report-commands)
  - [x64dbg Report and Annotations](#x64dbg-report-and-annotations)
  - [1. Memory Commands (`ghydra/cli/memory.py`)](#1-memory-commands-ghydraclimemorypy)
  - [2. Data Commands (`ghydra/cli/data.py`)](#2-data-commands-ghydraclidatapy)
  - [3. Structs Commands (`ghydra/cli/structs.py`)](#3-structs-commands-ghydraclistructspy)
  - [4. Xrefs Commands (`ghydra/cli/xrefs.py`)](#4-xrefs-commands-ghydraclixrefspy)
  - [5. Analysis Commands (`ghydra/cli/analysis.py`)](#5-analysis-commands-ghydraclianalysispy)
  - [6. UI Commands (`ghydra/cli/ui.py`)](#6-ui-commands-ghydracliuipy)
  - [7. Comments Commands (`ghydra/cli/comments.py`)](#7-comments-commands-ghydraclicommentspy)
  - [8. Project Commands (`ghydra/cli/project.py`)](#8-project-commands-ghydracliprojectpy)
  - [9. Remaining commands](#9-remaining-commands)
- [Implementation Pattern](#implementation-pattern)
- [Output Formatting](#output-formatting)
  - [Default Mode (Rich Terminal Output)](#default-mode-rich-terminal-output)
  - [JSON Mode (`--json` flag)](#json-mode---json-flag)
- [Testing Against Running Ghidra](#testing-against-running-ghidra)
- [API Endpoint Reference](#api-endpoint-reference)
- [Tips for Implementation](#tips-for-implementation)
- [Development Workflow](#development-workflow)
- [Architecture](#architecture)
- [Contributing](#contributing)
- [License](#license)
- [Reproducible runbooks and diffs (R6)](#reproducible-runbooks-and-diffs-r6)
- [Source-to-sink hypotheses (R5)](#source-to-sink-hypotheses-r5)
- [Mission mode (R8)](#mission-mode-r8)
- [Decompile cache (I11)](#decompile-cache-i11)
- [Fleet queries (R7)](#fleet-queries-r7)
- [BSim (R1)](#bsim-r1)
  - [The digital twin (R2)](#the-digital-twin-r2)
- [Worker connections and native repositories](#worker-connections-and-native-repositories)

<!-- /toc -->

## `ghydra stats` — what the session actually did

The bridge records one JSON object per MCP tool call under
`~/.ghydra/telemetry.jsonl` (local only — nothing is sent anywhere; disable
with `GHYDRA_TELEMETRY=0`). The log is capped at about 1 MB.

```bash
ghydra stats                    # calls, failures, latency, tokens per tool
ghydra stats --days 30          # a wider window
ghydra stats --reset            # delete the local log, then report
ghydra --json stats             # the raw report
```

When the log shows a pattern a composed tool replaces, the report names it:
4+ inspection calls point at `analysis_context_pack`, 4+ listings at
`programs_overview`, 4+ decompiles at `functions_batch_decompile`, and a slow
tool at `async_mode`.

## Overview

Ghydra CLI is a standalone command-line tool that exposes all the functionality of the GhydraMCP bridge in a terminal-friendly format. It supports both human-readable formatted output (with tables, syntax highlighting, and colors) and JSON output for scripting.

## Installation

Follow [Installation and building](GHYDRA_INSTALLATION.md#cli-tool-and-python-dependencies)
for uv, pip, editable environments, and Linux/NixOS setup. If you use asdf, run
`asdf reshim` after installation.

## Quick Start

```bash
# List all Ghidra instances
ghydra instances list

# Decompile a function
ghydra functions decompile --name main

# Read memory as hex dump
ghydra memory read --address 0x401000 --length 64

# Get JSON output for scripting
ghydra --json functions list
```

## Global Options

These are options on the **root** command, so they must come **before** the subcommand —
`ghydra --json functions list`, not `ghydra functions list --json` (the latter errors with a
usage error, since no subcommand redefines them):

- `--host, -h TEXT`: Ghidra host (default: from config or localhost)
- `--port, -p INTEGER`: Ghidra port (default: from config or 8192)
- `--json`: Output raw JSON instead of formatted text
- `--no-color`: Disable colored output (also honored via the `NO_COLOR` environment variable)
- `--verbose, -v`: Enable verbose output
- `--version`: Show version and exit
- `--help`: Show help message

## Agent / programmatic use

For scripts and AI agents, prefer one of these so output is parse-clean:

- `--json` is the recommended programmatic path: structured output you can pipe to `jq`, e.g. `ghydra --json functions list | jq '.result[].name'`.
- Colored (ANSI) output is auto-disabled whenever stdout is not a terminal (a pipe, a file, or a subprocess capture), so the default table output is already clean when captured by an agent. Color appears only in an interactive terminal.
- `--no-color` (or `NO_COLOR=1`) forces plain output even in a terminal, if you want tables without ANSI styling.

Earlier versions forced ANSI color codes on regardless of the output target, which corrupted hex-address parsing when an agent captured the output; that is fixed.

## The cross-tool target workflow

The five commands that make the static and the dynamic side work on **one**
target — the gateway chain of the unification plan. They print JSON on stdout,
unwrapped, because a script or an agent drives them.

```bash
ghydra target describe            # analyze_open: both sides, one TargetDescriptor
ghydra target locate main         # function_locate: the static address Ghidra knows
ghydra target breakpoint main     # breakpoint_set: locate, translate, set it
ghydra target run-to main         # run_to: resume to it, then report the registers
ghydra target decompile main      # decompile: the recovered C, addressed statically
```

`describe` is the `analyze_open` step: it pairs the Ghidra program with the loaded
module and reports `correlatable`. `breakpoint` is where the two address spaces meet:
it locates the function statically, translates
`runtime = static − image_base + module_base`, and sets the breakpoint — **unless the
two sides are not the same file**, in which case it exits with
`TARGET_NOT_SAME_BINARY` and does not touch the debugger.

`run-to` is the same refusal with a worse consequence if it were wrong: resuming a
different build is not a breakpoint in the wrong place, it is a process running. Its
timeout defaults to 10 s on purpose — the debugger's own default (30 s) is the
client's read timeout, and a run that takes the full time loses its answer.

The codes are the contract: `TARGET_NO_PROGRAM` (an instance did not answer — start
it), `TARGET_NOT_FOUND` (no such function — try another name), `TARGET_NO_CODE` (the
decompiler returned nothing), `TARGET_NOT_LOADED` (the debugger does not have the
binary open), `TARGET_NOT_SAME_BINARY` (a copy or a rebuild — the addresses of one do
not describe the other).

## The gateway: the workflow as MCP tools

`ghydra-gateway` is a **separate MCP server** (its own console script, not a
subcommand — a server on stdio must own stdout, and the CLI's root command prints).
It exposes the five-step chain as tools, so an agent can drive it without a shell:

| Tool | The plan's step | What it does |
| --- | --- | --- |
| `target_open` | `analyze_open` | both sides, one TargetDescriptor, identity verdict |
| `target_locate` | `function_locate` | the static address of a function |
| `target_breakpoint` | `breakpoint_set` | translate and set it, or refuse |
| `target_run_to` | `run_to` | resume to it, report the registers |
| `target_decompile` | `decompile` | the recovered C, addressed statically |

The names follow the contract (`namespace_verb`, snake_case); the plan's workflow
names are the *steps*, mapped in `ghydra/gateway.GATEWAY_STEPS`. Every tool answers
with a structured result — `success`, plus `code` and `reason` on a failure — because
an MCP tool that raises turns the contract's code into unstructured noise. The
refusal is the same one the CLI has: `target_breakpoint` and `target_run_to` answer
`TARGET_NOT_SAME_BINARY` and touch nothing when the two sides are different files.

```bash
ghydra-gateway                    # serve on stdio, for an MCP client
ghydra mcp-config --gateway       # one-entry client configuration for it
# --groups selects the bridge's groups; the gateway serves a fixed set of
# five tools, so the two flags are not combined (the command says so).
```

## The combined MCP client configuration

Phase 2 of the unification plan: one file that registers both servers, kept as
separate entries so a client can enable or disable each.

```bash
ghydra mcp-config                          # print it (the debugger token is masked)
ghydra mcp-config --groups core,functions  # a smaller tool list for the agent
ghydra mcp-config -o claude_desktop.json   # write it for a client
ghydra mcp-config --no-x64dbg              # only the Ghidra bridge
```

The two entries use the transports each server speaks: the bridge over **stdio**
(`uv run --script bridge_mcp_hydra.py`, with `GHYDRA_TOOL_GROUPS` and
`GHIDRA_HYDRA_HOST` in its environment), and the debugger over **HTTP** with its
bearer token. When the token is not known the debugger entry is **left out with the
reason** rather than written without an `Authorization` header — a server nobody can
authenticate against is worse than one that says what is missing.

The token is a secret and is handled like one: the printed configuration masks it
(`--show-secrets` prints it), and a written file contains it — the command says so
on stderr, because a bearer token with debugger control must not be committed.

## Configuration

Configuration file: `~/.ghydra/config.json`

Example configuration:
```json
{
  "default_host": "localhost",
  "default_port": 8192,
  "timeout": 10,
  "use_colors": true,
  "page_output": true,
  "max_pagination": 100,
  "kuna": {
    "enabled": false,
    "path": ""
  }
}
```

Environment variables:
- `GHYDRA_HOST`: Override default Ghidra host
- `GHYDRA_PORT`: Override default Ghidra port
- `GHYDRA_AUTH_TOKEN`: Send `Authorization: Bearer <token>` with every request. The plugin only
  demands a token when it was started with `GHYDRA_AUTH_TOKEN` (or
  `-Dghidra.mcp.auth.token`); with no token configured the API stays open, so nothing is sent
  and an open server is not answered with a 401. The token is never logged.
- `GHYDRA_KUNA`: Enable the Kuna decompiler integration (`1`, `true`, `yes`, `on`)
- `GHYDRA_KUNA_PATH`: Path to the `kuna` executable
- `GHYDRA_KUNA_TIMEOUT`: Timeout in seconds for a Kuna call (default: 900)

The `kuna` section of the config file wins over the environment: `"enabled": false` keeps the
Kuna integration off even when `GHYDRA_KUNA=1` is set, and `kuna.path` overrides
`GHYDRA_KUNA_PATH`. A config file without an `enabled` value leaves the decision to the
environment.

## Implemented Command Groups

### Instances Commands

Manage multiple Ghidra instances:

```bash
# List all instances (auto-discovers on ports 8192-8201)
ghydra instances list

# Discover instances on custom range
ghydra instances discover --start-port 8192 --end-port 8220

# Discover on different host
ghydra instances discover --host 192.168.1.100

# Register an instance manually
ghydra instances register --port 8195

# Set current working instance
ghydra instances use --port 8195

# Get current instance info
ghydra instances current

# Unregister an instance
ghydra instances unregister --port 8195
```

### Scripts Commands

Run Java GhidraScript or Python 3 (PyGhidra) scripts. Disabled server-side by
default: start Ghidra with `-Dghidra.dev.allowScripts=true` (or
`GHYDRA_ALLOW_SCRIPTS=1`). Running a script is arbitrary code execution.

```bash
ghydra scripts list
ghydra scripts run --name FixupNoReturnFunctionsScript.java
ghydra scripts run --file ./MassRename.java --arg prefix_
ghydra scripts run --file ./probe.py                     # .py selects Python 3
ghydra scripts run --filename probe.py --language python --code "println('hi')"
```

`--language` accepts `java` (default) or `python`. A `.py` `--file`/`--filename`
also selects Python 3 and is forwarded so the server preserves the extension —
sending only the source text used to lose it and produce a `.java` file. Python
3 requires Ghidra launched through `pyghidraRun`; installing the extension alone
does not initialize the Python runtime.

### Functions Commands

Analyze and manipulate functions:

```bash
# List all functions
ghydra functions list

# List with filtering
ghydra functions list --name-contains main
ghydra functions list --name-matches "^sub_.*"
ghydra functions list --limit 50

# Get function details
ghydra functions get --name main
ghydra functions get --address 0x401000

# Decompile function
ghydra functions decompile --name main
ghydra functions decompile --address 0x401000
ghydra functions decompile --name main --start-line 10 --end-line 20
ghydra functions decompile --name main --max-lines 50
ghydra functions decompile --name main --with-addresses   # the address behind every line

# Disassemble function
ghydra functions disassemble --name main
ghydra functions disassemble --address 0x401000

# Create function
ghydra functions create --address 0x401500

# Rename function
ghydra functions rename --old-name sub_401000 --new-name main
ghydra functions rename --address 0x401000 --new-name main

# Set function signature
ghydra functions set-signature --name main --signature "int main(int argc, char **argv)"

# Get function variables
ghydra functions get-variables --name main

# Rename or retype a local variable (by function name or address)
ghydra functions set-variable --name main --variable size --data-type "uint32_t"
ghydra functions set-variable --address 0x401000 --variable i --new-name index

# Get the control-flow graph (basic blocks and edges)
ghydra functions get-cfg --name main
ghydra functions get-cfg --address 0x401000

# Get decompiled p-code operations (runs a real decompilation)
ghydra functions get-pcode --name main
ghydra functions get-pcode --address 0x401000

# Set function comment
ghydra functions set-comment --address 0x401000 --comment "Main entry point"
```

> `set-variable` is the single command for renaming or retyping a local variable. (The older
> `update-variable`, which required `--address` and used `--variable-name`/`--new-data-type`,
> was removed in 3.0.0 — use `set-variable`, which also accepts `--name`.)

`--with-addresses` adds a map from the decompiler's line number to the address of the
instruction behind that line, so a statement in the C can be pointed at the exact
instruction it came from. It is only sent when the flag is given, so an answer that does
not ask for it stays exactly what it was.

### Decompile, Patch and Review Commands

Assemble replacement instructions, keep a snapshot of a decompilation to diff against
later, run a decompilation in the background and read the struct layout a function's
accesses suggest.

```bash
# Preview the bytes an assembly would write (nothing is written)
ghydra functions patch --address 0x401000 --assembly "mov eax, 1"

# Write them (--apply is what writes; the preview is the default)
ghydra functions patch --address 0x401000 --assembly "mov eax, 1" --apply

# Store the current decompilation as a snapshot
ghydra functions snapshot --address 0x401000

# Compare the current decompilation with that snapshot
ghydra functions diff --address 0x401000
ghydra functions diff --address 0x401000 --context 10

# Start a decompilation in the background and follow it
ghydra functions decompile-job --address 0x401000
ghydra functions job-status --job-id 42
ghydra functions job-cancel --job-id 42

# The struct layout the accesses of the function suggest
ghydra functions struct-suggestions --address 0x401000
```

| Command | Endpoint | Notes |
| --- | --- | --- |
| `ghydra functions patch --address --assembly` | `POST /functions/{address}/patch` | **previews by default**: the bytes are only written with `--apply`, and the answer carries the bytes before and after |
| `ghydra functions snapshot --address` | `POST /functions/{address}/decompile/snapshot` | stores the decompilation and its SHA-256; `--style`, `--syntax-tree` and `--with-addresses` choose the decompiler options |
| `ghydra functions diff --address` | `GET /functions/{address}/decompile/diff` | the line diff against the stored snapshot; `--context` (default 3) is how many unchanged lines are kept around a change |
| `ghydra functions decompile-job --address` | `POST /functions/{address}/decompile/jobs` | answers `202` with the job id; the decompilation runs on the server, so a long function does not hold the request open |
| `ghydra functions job-status --job-id` | `GET /decompile/jobs/{jobId}` | the status is `running`, `cancelling`, `done` or `failed` |
| `ghydra functions job-cancel --job-id` | `POST /decompile/jobs/{jobId}/cancel` | asks a running job to stop |
| `ghydra functions struct-suggestions --address` | `GET /functions/{address}/struct-suggestions` | the accesses grouped by base pointer; a function the decompiler could not decompile is a 404 |

`patch` sends `dryRun` **always and explicitly**: the server treats an absent flag as a
dry run, so only `--apply` (`"dryRun": false`) writes the bytes. `snapshot`, `diff` and
`decompile-job` also take `--timeout` (the decompiler timeout in seconds), `--style`,
`--syntax-tree` and `--with-addresses`; `struct-suggestions` takes `--timeout`.

`--assembly` takes **one instruction per line**, so a multi-line value needs a real newline
in it (in bash: `--assembly $'mov eax, 1\nret'`).

### The four composed commands

Four commands that answer a question in one call, where the pieces were all there and the agent
paid a call for each. They close the four native gaps against the REA — the comparison is in
[REA_PARITY.md](REA_PARITY.md).

```bash
# Decompile a list of functions in one call
ghydra functions decompile-batch --targets '["main","0x401000"]'
ghydra functions decompile-batch --targets main,strcmp

# The references to a name, resolved and collected
ghydra xrefs find-by-name strlen
ghydra xrefs find-by-name "FOM::Read"

# What is at this address: the symbol, the function, the data, the code,
# the comments and the references on both sides
ghydra inspect-address 0x140001008

# How does A reach B
ghydra analysis trace-call-path --from main --to strcmp
ghydra analysis trace-call-path --from 0x401000 --to 0x402000 --max-depth 12
```

| Command | Endpoint | Notes |
| --- | --- | --- |
| `ghydra functions decompile-batch --targets` | `POST /functions/decompile-batch` | the targets are JSON text, a comma-separated list or one name; a target that resolves to nothing is reported as a failed entry and the rest are still decompiled |
| `ghydra xrefs find-by-name NAME` | `GET /xrefs/to-name/{name}` | a bare name matches every namespace, a qualified one matches that namespace; a name that resolves to nothing is a 404 |
| `ghydra inspect-address ADDRESS` | `GET /inspect/address/{address}` | one traversal, one answer |
| `ghydra analysis trace-call-path --from --to` | `GET /analysis/call-path` | the shortest path Ghidra knows about; `--max-depth` is at most 16 |

And four more that came out of the same comparison with the REA — the composed calls:

```bash
# Who calls this function, and what does it call?
ghydra analysis callers 0x140001008
ghydra analysis callees 0x1400373f0

# A page of them, when there are more than the page holds
ghydra analysis callers 0x140027bc0 --offset 0 --limit 50

# Everything about one function: the decompilation, the callers, the callees, the references
ghydra functions analyze --address 0x140001008
ghydra functions analyze --name main

# What is this binary: what it is, how it is laid out, how much is in it, what it imports
ghydra analysis overview
```

| Command | Endpoint | Notes |
| --- | --- | --- |
| `ghydra analysis callers ADDR` | `GET /analysis/callers/{address}` | the functions that reach this one; `--offset` and `--limit` take a page, and the answer says how many there are in total when the page holds fewer |
| `ghydra analysis callees ADDR` | `GET /analysis/callees/{address}` | the functions this one calls; `--offset` and `--limit` take a page |
| `ghydra functions analyze --name/--address` | several | one call that gathers the function, its decompilation, its callers, its callees and its references |
| `ghydra analysis overview` | several | the program, its segments, its counts and its imports |

### Search Commands

One query across functions, symbols, strings, comments and bytes.

```bash
# Search everything
ghydra search query "malloc"

# Only one kind
ghydra search query "http" --kind strings

# Several kinds and a shorter page
ghydra search query "flag" --kind functions --kind symbols --limit 20
```

| Option | What it is |
| --- | --- |
| `--kind` | one of `functions`, `symbols`, `strings`, `comments`, `bytes`; repeat it for more than one. Without it every kind is searched |
| `--limit` | how many hits to return (default: 100) |

Backs `GET /search`. The hits come back **ranked** — an exact name match first, then a
prefix, then a substring — and the answer says how many of them each kind contributed. The
kind is checked before the request, so a typo is caught locally and costs no round trip.

### Batch Commands

Many analysis edits in one transaction, so the whole set can be taken back as a unit.

```bash
# A file with the operations
ghydra batch run --file ops.json

# One operation inline
ghydra batch run --op rename_function --arg address=401000 --arg new_name=main

# Keep going after a failure instead of rolling the whole batch back
ghydra batch run --file ops.json --no-stop-on-error
```

| Option | What it is |
| --- | --- |
| `--file` | a JSON file with the operations: a list, or an object with an `operations` list and an optional `stopOnError` |
| `--op` | one operation to apply inline (e.g. `rename_function`) |
| `--arg` | an argument of the inline operation, as `key=value`; repeat it for more |
| `--stop-on-error` / `--no-stop-on-error` | roll the whole batch back on the first failure (the default), or keep going with one transaction per operation |

Backs `POST /batch`. The file and the inline operation can be given together — they are
applied in that order. `--stop-on-error` wins over the file; without either the server
default applies (stop on the first failure). The server accepts at most **500** operations
per batch.

### Program Undo Commands

The undo stack of the current program.

```bash
# What can be undone and redone
ghydra program undo-state

# Take one edit back, or three
ghydra program undo
ghydra program undo --steps 3

# Put them back
ghydra program redo
ghydra program redo --steps 3
```

| Option | What it is |
| --- | --- |
| `--steps` | how many transactions to undo or redo (default: 1) |

Backs `GET /program/undo-state`, `POST /program/undo` and `POST /program/redo`. The stack
entries are the transaction names GhidraMCP writes, so `undo-state` reads as the list of
the edits that can be taken back.

### Raw Image Commands

Define raw image data so a captured framebuffer renders inline in the Listing view. Added in 3.0.0.

```bash
# Define a raw image at an address
ghydra raw-image define --address 0x401000 --width 128 --height 64 --format RGB565

# 320x240 ARGB8888, big-endian byte order
ghydra raw-image define -a 0x402000 --width 320 --height 240 --format ARGB8888 --endian big

# Always pair with --json for scripting
ghydra --json raw-image define -a 0x401000 --width 64 --height 64 --format RGB565
```

Options:

- `--address` / `-a` (**required**): where the image data starts.
- `--width` / `--height` (**required**): dimensions in pixels, both positive.
- `--format`: `RGB565` (default), `RGB888`, `ARGB8888`, `RGB332`, `ARGB4444`,
  `1bpp`, `2bpp`, `4bpp`, `8bpp`, and the descriptive aliases `1bpp_Monochrome`,
  `2bpp_Grayscale`, `4bpp_Grayscale`, `8bpp_Grayscale`.
- `--endian`: `little` (default) or `big`.

Backs `POST /raw-image/define`. The command clears any code units overlapping the target
range and creates the data in a single transaction.

```bash
# Remove the raw image at one address
ghydra raw-image cleanup --address 0x401000

# Sweep every RawImage in the program
ghydra raw-image cleanup --all

# Machine-readable
ghydra --json raw-image cleanup --all
```

Options:

- `--address` / `-a`: the raw image to clear. Required unless `--all`.
- `--all`: clear every RawImage data item in the program.

Backs `POST /raw-image/cleanup`. Clearing a code unit leaves the bytes **undefined** — nothing is
deleted. Collection and clearing run in one transaction, so a failure part-way through `--all`
rolls the whole sweep back. Cleaning up when nothing is defined reports `removed: 0` rather than
failing. `addresses` is capped at 100 in the response (`addressesTruncated` flags when the cap
bites), but `removed` and `bytes` always reflect the full sweep.

Passing `--address` where something other than a RawImage is defined is an error — the CLI will
not clear an unrelated data item.

### Kuna Commands

Drive the [Kuna](https://github.com/Noelo-Lab/kuna) decompiler CLI directly. These commands run on
this machine and need **no Ghidra instance** — useful for a file that is not open in Ghidra, a
packed sample, or a second opinion on a function.

The integration is opt-in, because it lets the CLI run a program on the host:

```bash
export GHYDRA_KUNA=1
```

or in `~/.ghydra/config.json`:

```json
{ "kuna": { "enabled": true, "path": "/usr/local/bin/kuna" } }
```

The config file wins when both are set. `ghydra kuna status` reports which one decided.

```bash
# Is the integration enabled, and which binary did it resolve?
ghydra kuna status

# Size up a binary: function count, entry point, reachability
ghydra kuna summary ./challenge.exe

# List the recovered functions
ghydra kuna functions ./challenge.exe --limit 20
ghydra kuna functions ./challenge.exe --name main

# Decompile one function
ghydra kuna decompile ./challenge.exe main
ghydra kuna decompile ./challenge.exe 0x401000 --addr

# Disassemble and read bytes
ghydra kuna disassemble ./challenge.exe main
ghydra kuna read ./challenge.exe 0x401000 --bytes 32

# Search strings (the pattern is required: an unfiltered scan is huge)
ghydra kuna strings ./challenge.exe '(?i)password|flag'

# Find crypto constants and the functions that use them
ghydra kuna crypto ./challenge.exe --algorithm AES

# Cross-references of a symbol
ghydra kuna xrefs ./challenge.exe main --direction to

# Unpack a UPX image
ghydra kuna unpack ./packed.exe -o ./unpacked.exe

# Machine-readable
ghydra --json kuna summary ./challenge.exe
```

Kuna loads and analyses the whole image on every invocation, so a large binary costs seconds per
call. Export it once and read the result from disk instead:

```bash
# Analyse once, write the recovered C, the disassembly and an index to disk
ghydra kuna export ./challenge.exe -o ./challenge.kuna

# Then read from the export
ghydra kuna export-read ./challenge.kuna main
ghydra kuna export-read ./challenge.kuna main --artifact asm
ghydra kuna export-read ./challenge.kuna --artifact index
```

Without `-o`, the export goes to `~/.ghydra/kuna/<digest of path and mtime>/`, so re-analysing the
same file reuses the same directory — and, in fact, reuses the export that is already there
instead of analysing the binary again. The digest is 12 hex characters and it is enough to read
the export:

```bash
ghydra kuna status                    # lists the exports on this machine with their digests
ghydra kuna export-read 9f2c1a4b7e03 main
```

### IDA Pro Commands

Drive an external [ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) HTTP JSON-RPC server (IDA GUI plugin or `idalib-mcp`) alongside Ghidra, or read cached disk exports (`GHYDRA_IDA=1` or `{"ida": {"enabled": true}}` in `~/.ghydra/config.json`). See [IDA Pro integration](GHYDRA_IDA.md) for setup, safety limits, and persistent disk exports.

| Command | What it does |
| --- | --- |
| `ghydra ida instances` | List discovered `ida-pro-mcp` GUI and `idalib` worker instances |
| `ghydra ida status` | Check active IDA MCP endpoint and open database metadata |
| `ghydra ida survey` | Run IDA single-call binary triage (`survey_binary`) |
| `ghydra ida functions` | List functions in the active IDA database |
| `ghydra ida decompile` | Decompile a function via Hex-Rays (`<target>`) |
| `ghydra ida disasm` | Disassemble a function or address in IDA (`<target>`) |
| `ghydra ida xrefs` | Query IDA cross-references (`--direction to\|from\|both`) |
| `ghydra ida strings` | Search strings in IDA with regex filtering |
| `ghydra ida correlate` | Map IDA and Ghidra addresses by RVA |
| `ghydra ida sync` | Preview or apply function names, comments, and signatures between Ghidra and IDA |
| `ghydra ida call` | Invoke an arbitrary allow-listed `ida-pro-mcp` tool |
| `ghydra ida export` | Export Hex-Rays C, disassembly, and JSONL index to disk (`--backend mcp\|idalib`) |
| `ghydra ida exports` | List cached IDA disk exports under `~/.ghydra/ida` |
| `ghydra ida export-read` | Read C, disassembly, index, or README from a cached IDA export |

```bash
export GHYDRA_IDA=1
ghydra ida instances
ghydra ida status
ghydra ida decompile main
ghydra ida sync --direction ida-to-ghidra --with-signatures --apply
ghydra ida export --backend idalib --idb ./sample.i64
ghydra ida exports
```

### Frida (`ghydra frida`)

Opt-in dynamic instrumentation, Stalker coverage, API hook scenarios, behavioral diffs, and memory dumps (`GHYDRA_FRIDA=1` or `{"frida": {"enabled": true}}`):

| Command | What it does |
| --- | --- |
| `ghydra frida status` | Report `frida` package availability and opt-in gate status |
| `ghydra frida processes` | List running processes visible to Frida |
| `ghydra frida modules` | List loaded modules in a live PID/process |
| `ghydra frida capture` | Attach/spawn and capture hooked API calls and Stalker blocks |
| `ghydra frida captures` | List saved capture artifacts on disk |
| `ghydra frida compare` | Diff two saved Frida captures for changed blocks and APIs |
| `ghydra frida correlate` | Map captured runtime addresses back into the open Ghidra program |
| `ghydra frida dump-memory` | Dump readable process memory ranges to a capture directory |
| `ghydra frida script` | Execute a custom Frida JS agent script and collect JSON events |

### Micro-Emulator (`ghydra emu`)

Opt-in Unicorn CPU micro-emulator sandbox (`GHYDRA_EMU=1` or `{"emu": {"enabled": true}}`):

| Command | What it does |
| --- | --- |
| `ghydra emu status` | Report Unicorn/Capstone availability and supported architectures |
| `ghydra emu run` | Emulate raw hex machine code with initial registers and memory recovery |
| `ghydra emu function` | Fetch bytes/architecture from a Ghidra function and emulate it locally |
| `ghydra emu trace-values` | Step through a Ghidra function slice and record watched register evolution |

### Deep Triage (`ghydra triage`)

Standalone local binary layout inspection, capability detection, string deobfuscation, and safe firmware extraction:

| Command | What it does |
| --- | --- |
| `ghydra triage status` | Check optional `lief`, `capa`, `floss`, `unblob`, and `binwalk` backends |
| `ghydra triage layout` | Inspect ELF/PE/Mach-O/DEX headers, sections, libraries, and mitigations |
| `ghydra triage capa` | Run Mandiant `capa -j` and normalize capabilities & ATT&CK tactics |
| `ghydra triage floss` | Run FLARE `floss -j` and surface decoded, stack, tight, and static strings |
| `ghydra triage extract` | Extract firmware/containers via `unblob`/`binwalk` skipping symlinks and traversals |

## x64dbg Commands

The `x64dbg` group drives the [x64dbg MCP server](https://github.com/duty1g/x64dbg-mcp-server), the
plugin that lives inside the debugger. It is local: no Ghidra instance is involved for the
debugger itself, but the workflow commands read the image base from Ghidra.

```bash
# Is the debugger there, and what is it looking at
ghydra x64dbg status

# The plugin's catalogue: eighty tools, with their schemas
ghydra x64dbg tools

# Call any of them by name
ghydra x64dbg call GetAllRegisters
ghydra x64dbg call SetBreakpoint --arg target=0x7FF7A1234000
ghydra x64dbg call ReadMemory --json-args '{"address": "0x7FF7A1234000", "size": 64}'

# The tools that block need more time than the default 30 seconds
ghydra x64dbg call WaitForEvent --json-args '{"timeoutMs": 60000}' --timeout 90

# How the Ghidra program and the x64dbg session line up
ghydra x64dbg target

# A breakpoint on a Ghidra address, translated into the runtime address
ghydra x64dbg breakpoint 0x140001234

# Move the instruction pointer there
ghydra x64dbg go-to 0x140001234

# Machine-readable
ghydra --json x64dbg target
```

The addresses are the **static** ones — the addresses Ghidra shows. The translation is
`runtime = static − image_base + module_base`, and the two binaries are matched by full path
first and by file name second.

An address is read as hexadecimal however it is written, so `0x140001234` and `140001234` are
the same number. `--arg` sends strings only: a parameter the plugin wants as a number needs
`--json-args`.

The plugin wants a bearer token, and it writes it to its own `mcp_config.json`. Pointing at the
installation is enough:

```json
{
  "x64dbg": {
    "path": "C:/tools/x64dbg"
  }
}
```

`"host"`, `"port"` and `"token"` set it outright, and `GHYDRA_X64DBG_HOST`, `GHYDRA_X64DBG_PORT`
and `GHYDRA_X64DBG_TOKEN` do the same from the environment. The config file wins.

**[GHYDRA_X64DBG.md](GHYDRA_X64DBG.md)** is the full reference.

### Doctor, Inspect, Evidence and Session Commands

```bash
# Is everything in place on this machine, and what is not?
ghydra doctor

# What is this target, and what does it need?
ghydra inspect C:\bin\cmd.exe

# Record a finding, and give it an ID
ghydra evidence add --kind function --address 0x140001000 \
    --name decrypt_blob --note "the key comes from the serial" --tags crypto

# What was found
ghydra evidence list --tag crypto

# Take the findings with you
ghydra evidence export --output out

# Open a binary and keep it available under a name
ghydra session open C:\bin\cmd.exe --name cmd

# What is open
ghydra session list

# End it; the analysis is saved first
ghydra session close s-3f9a21c4
```

| Command | What it does |
| --- | --- |
| `ghydra doctor` | checks the installation, the JDK it needs, the extension, the port, the project directory, the API, Kuna and the x64dbg plugin; every problem carries the command that solves it |
| `ghydra inspect <target>` | identifies a file from its bytes - a PE, an ELF, a Mach-O, a DEX, an APK, a WASM module, an EVM contract, a firmware image, a JavaScript or Electron application, a core dump, a plist, a HAR capture - and says what each one needs |
| `ghydra evidence add` | records a finding and gives it an ID (`EV-0001`) that never changes and is never given out twice |
| `ghydra evidence list` | filters the findings by kind, tag, address or text |
| `ghydra evidence export` | writes the ledger as a bundle: a Markdown document to read and a JSON one to read with a program |
| `ghydra session open` | analyses a binary and keeps it available under a name; the session outlives the shell that opened it |
| `ghydra session list` | the sessions, and what state they are in |
| `ghydra session close` | ends a session, saving the analysis on the way out |

The `doctor` exits with a non-zero status when something is wrong, so it can be used as a gate.

## The other command groups

The following command groups follow the same pattern as `instances` and `functions`.

### Headless Commands

Run the GhidraMCP API without a window. A headless Ghidra run imports and analyses the binary and
then serves the same REST API the CodeBrowser plugin serves. See
[GHYDRA_HEADLESS.md](GHYDRA_HEADLESS.md) for the full reference.

```bash
# Analyse a binary and serve the API on 8192
ghydra headless start C:\bin\cmd.exe --port 8192

# What is running
ghydra headless status

# End it; the analysis is saved first
ghydra headless stop
```

| Option | What it is |
| --- | --- |
| `--port`, `-p` | the port to serve on (default: 8192) |
| `--project-dir` | where the Ghidra project lives (default: `~/ghidra_projects`) |
| `--project-name` | the name of the project (default: the name of the binary, with a mark of its path) |
| `--ghidra-home` | the Ghidra installation (default: `GHIDRA_HOME`) |
| `--java-home` | the JDK (default: `JAVA_HOME`) |
| `--timeout` | how long to wait for the API, in seconds (default: 900) |
| `--raw` | force BinaryLoader instead of format autodetection |
| `--language-id` | full native language ID; required with `--raw` |
| `--image-base` | unsigned decimal or `0x` hexadecimal load address; required with `--raw` |
| `--compiler-spec` | optional compiler-spec ID for raw import |

The project goes to `ghidra_projects` in your home directory: Ghidra refuses a project path with an
element that starts with a dot, so `~/.ghidra` is not a place a project can live.

For raw firmware, use `ghydra headless start firmware.bin --raw --language-id
ARM:LE:32:Cortex --image-base 0x08000000`. The same options apply to
`session open`, and `session reopen` retains them. Do not guess a mapping from
the filename. See [raw import](GHYDRA_HEADLESS.md#raw-firmware-and-unstructured-images)
for CLI/MCP examples and reuse safeguards.

### Report Commands

Build a report on a binary: Ghidra and Kuna side by side, and the annotations for the debugger.

```bash
# The whole report: the document, the data and the annotations
ghydra report build C:\bin\cmd.exe --output out

# Without Kuna
ghydra report build C:\bin\cmd.exe --no-kuna
```

| Option | What it is |
| --- | --- |
| `--output`, `-o` | where the files go (default: the current directory) |
| `--port`, `-p` | the port of the Ghidra instance (default: 8192) |
| `--ghidra-home` | the Ghidra installation (default: `GHIDRA_HOME`) |
| `--java-home` | the JDK (default: `JAVA_HOME`) |
| `--timeout` | how long to wait for the analysis and the API (default: 900) |
| `--no-kuna` | do not run Kuna; the report carries Ghidra alone |
| `--no-headless` | do not start a headless run; use the instance that is already there |
| `--keep` | leave the headless run running when the report is done |
| `--max-functions` | how many functions to read (default: 400) |
| `--max-strings` | how many strings to read (default: 300) |
| `--max-decompile` | how many functions to decompile (default: 12) |
| `--max-annotations` | how many annotations to prepare (default: 60) |

The three files are `<name>-report.md`, `<name>-report.json` and `<name>-x64dbg.json`.

### x64dbg Report and Annotations

Take down what the debugger is doing, and put the annotations of a report into it.

```bash
# The snapshot: state, registers, modules, breakpoints, disassembly, stack, memory map
ghydra x64dbg report --output out

# Put the annotations of a report into the debugger
ghydra x64dbg annotate out\cmd-x64dbg.json --bookmarks
```

| Option | What it is |
| --- | --- |
| `--output`, `-o` | where the files go (default: the current directory) |
| `--name` | the name of the files (default: `x64dbg-report`) |
| `--instructions` | how many instructions to disassemble (default: 16) |

The annotations take the addresses in the file — the ones in the binary — and translate them into
the addresses of the live process. `--mode Label` sets labels instead of comments, and `--limit`
says how many of them to apply.

# Analyse a binary and serve the API on 8192
ghydra headless start C:\bin\cmd.exe --port 8192

# What is running
ghydra headless status

# End it; the analysis is saved first
ghydra headless stop
```

| Option | What it is |
| --- | --- |
| `--port`, `-p` | the port to serve on (default: 8192) |
| `--project-dir` | where the Ghidra project lives (default: `~/ghidra_projects`) |
| `--project-name` | the name of the project (default: the name of the binary, with a mark of its path) |
| `--ghidra-home` | the Ghidra installation (default: `GHIDRA_HOME`) |
| `--java-home` | the JDK (default: `JAVA_HOME`) |
| `--timeout` | how long to wait for the API, in seconds (default: 900) |

The project goes to `ghidra_projects` in your home directory: Ghidra refuses a project path with an
element that starts with a dot, so `~/.ghidra` is not a place a project can live.

# The whole report: the document, the data and the annotations
ghydra report build C:\bin\cmd.exe --output out

# Without Kuna
ghydra report build C:\bin\cmd.exe --no-kuna
```

| Option | What it is |
| --- | --- |
| `--output`, `-o` | where the files go (default: the current directory) |
| `--port`, `-p` | the port of the Ghidra instance (default: 8192) |
| `--ghidra-home` | the Ghidra installation (default: `GHIDRA_HOME`) |
| `--java-home` | the JDK (default: `JAVA_HOME`) |
| `--timeout` | how long to wait for the analysis and the API (default: 900) |
| `--no-kuna` | do not run Kuna; the report carries Ghidra alone |
| `--no-headless` | do not start a headless run; use the instance that is already there |
| `--keep` | leave the headless run running when the report is done |
| `--max-functions` | how many functions to read (default: 400) |
| `--max-strings` | how many strings to read (default: 300) |
| `--max-decompile` | how many functions to decompile (default: 12) |
| `--max-annotations` | how many annotations to prepare (default: 60) |

The three files are `<name>-report.md`, `<name>-report.json` and `<name>-x64dbg.json`.

# The snapshot: state, registers, modules, breakpoints, disassembly, stack, memory map
ghydra x64dbg report --output out

# Put the annotations of a report into the debugger
ghydra x64dbg annotate out\cmd-x64dbg.json --bookmarks
```

| Option | What it is |
| --- | --- |
| `--output`, `-o` | where the files go (default: the current directory) |
| `--name` | the name of the files (default: `x64dbg-report`) |
| `--instructions` | how many instructions to disassemble (default: 16) |

The annotations take the addresses in the file — the ones in the binary — and translate them into
the addresses of the live process. `--mode Label` sets labels instead of comments, and `--limit`
says how many of them to apply.

### 1. Memory Commands (`ghydra/cli/memory.py`)

```python
"""Memory operations commands."""

import click
from ..client.exceptions import GhidraError
from ..utils import should_page, page_output


@click.group('memory')
def memory():
    """Memory read/write commands."""
    pass


@memory.command('read')
@click.option('--address', '-a', required=True, help='Memory address (hex)')
@click.option('--length', type=int, default=16, help='Number of bytes to read')
@click.option('--format', type=click.Choice(['hex', 'base64', 'string']), default='hex', help='Output format')
@click.pass_context
def read_memory(ctx, address, length, format):
    """Read bytes from memory.

    Examples:
        ghydra memory read --address 0x401000
        ghydra memory read --address 0x401000 --length 64
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']
    config = ctx.obj['config']

    try:
        params = {
            'length': length,
            'format': format
        }

        response = client.get(f'memory/{address.lstrip("0x")}', params=params)
        output = formatter.format_memory(response)

        if should_page(config, ctx.obj['output_json']):
            page_output(output, use_pager=config.page_output)
        else:
            click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        click.echo(error_output, err=True)
        ctx.exit(1)


@memory.command('write')
@click.option('--address', '-a', required=True, help='Memory address (hex)')
@click.option('--bytes-data', required=True, help='Data to write')
@click.option('--format', type=click.Choice(['hex', 'base64', 'string']), default='hex', help='Input format')
@click.pass_context
def write_memory(ctx, address, bytes_data, format):
    """Write bytes to memory (use with caution).

    Examples:
        ghydra memory write --address 0x401000 --bytes-data "4883EC10"
    """
    client = ctx.obj['client']
    formatter = ctx.obj['formatter']

    try:
        data = {
            'bytes': bytes_data,
            'format': format
        }

        response = client.post(f'memory/{address.lstrip("0x")}', json_data=data)
        output = formatter.format_simple_result(response)
        click.echo(output)

    except GhidraError as e:
        error_output = formatter.format_error(e)
        click.echo(error_output, err=True)
        ctx.exit(1)
```

Then add to `main.py`:
```python
from . import instances, functions, memory

cli.add_command(memory.memory)
```

### 2. Data Commands (`ghydra/cli/data.py`)

```python
@click.group('data')
def data():
    """Data item management commands."""
    pass

@data.command('list')
# Add options: --offset, --limit, --addr, --name, --name-contains, --type
# Endpoint: GET /data with params

@data.command('list-strings')
# Options: --offset, --limit, --filter
# Endpoint: GET /data/strings

@data.command('create')
# Options: --address, --data-type, --size
# Endpoint: POST /data/{address}

@data.command('rename')
# Options: --address, --name
# Endpoint: PATCH /data/{address}

@data.command('delete')
# Options: --address
# Endpoint: DELETE /data/{address}

@data.command('set-type')
# Options: --address, --data-type
# Endpoint: PATCH /data/{address}/type
```

### 3. Structs Commands (`ghydra/cli/structs.py`)

```python
@click.group('structs')
def structs():
    """Struct data type management commands."""
    pass

@structs.command('list')
# Options: --offset, --limit, --category
# Endpoint: GET /structs

@structs.command('get')
# Options: --name
# Endpoint: GET /structs/{name}

@structs.command('create')
# Options: --name, --category, --description
# Endpoint: POST /structs

@structs.command('add-field')
# Options: --struct-name, --field-name, --field-type, --offset, --comment
# Endpoint: POST /structs/{struct_name}/fields

@structs.command('update-field')
# Options: --struct-name, --field-name OR --field-offset, --new-name, --new-type, --new-comment
# Endpoint: PATCH /structs/{struct_name}/fields/{field_name_or_offset}

@structs.command('delete')
# Options: --name
# Endpoint: DELETE /structs/{name}
```

### 4. Xrefs Commands (`ghydra/cli/xrefs.py`)

```python
@click.group('xrefs')
def xrefs():
    """Cross-reference analysis commands."""
    pass

@xrefs.command('list')
# Options: --to-addr, --from-addr, --type, --offset, --limit
# Endpoint: GET /xrefs with params
# Note: At least one of --to-addr or --from-addr required
```

### 5. Analysis Commands (`ghydra/cli/analysis.py`)

```python
@click.group('analysis')
def analysis():
    """Program analysis commands."""
    pass

@analysis.command('run')
# Options: --analysis-options (JSON dict)
# Endpoint: POST /analysis

@analysis.command('get-callgraph')
# Options: --name, --address, --max-depth
# Endpoint: GET /analysis/callgraph/{name_or_address}

@analysis.command('get-dataflow')
# Options: --address, --direction (forward/backward), --max-steps
# Endpoint: GET /analysis/dataflow/{address}

@analysis.command('status')
# Endpoint: GET /analysis/status
```

### 6. UI Commands (`ghydra/cli/ui.py`)

```python
@click.group('ui')
def ui():
    """UI integration commands."""
    pass

@ui.command('get-current-address')
# Endpoint: GET /ui/current-address

@ui.command('get-current-function')
# Endpoint: GET /ui/current-function
```

### 7. Comments Commands (`ghydra/cli/comments.py`)

```python
@click.group('comments')
def comments():
    """Comment management commands."""
    pass

@comments.command('set')
# Options: --address, --comment, --comment-type (plate/pre/post/eol/repeatable)
# Endpoint: POST /comments/{address}
```

### 8. Project Commands (`ghydra/cli/project.py`)

```python
@click.group('project')
def project():
    """Project management commands."""
    pass

@project.command('info')
# Endpoint: GET /project

@project.command('list-files')
# Options: --folder, --recursive, --offset, --limit
# Endpoint: GET /project/files

@project.command('open-file')
# Options: --path
# Endpoint: POST /project/open
```

The program listing and the closing of a program gained one filter and one flag:

```bash
# Only the programs whose name contains this text
ghydra project list-programs --name-contains malware

# Close a program that has unsaved changes (they are discarded)
ghydra project delete-program --force
```

| Option | What it is |
| --- | --- |
| `--name-contains` (on `list-programs`) | only the programs whose name contains this text (case-insensitive). The answer carries the `programId`, the project and whether the program is open |
| `--force` (on `delete-program`) | close the program even when it has unsaved changes, discarding them. Without it the server answers `409 PROGRAM_HAS_UNSAVED_CHANGES`; save the program first |

### 9. Remaining commands

The groups above show the common commands; the rest of the click tree is listed
here so every command has a line in this reference. The generated
[cheat sheet](GHYDRA_CHEATSHEET.md) is the always-current one-liner list.

| Command | What it does |
| --- | --- |
| `ghydra analysis capabilities-summary` | Rank ATT&CK/MBC-style capability leads for the loaded binary |
| `ghydra analysis context-pack` | Answer one question about the binary in a single budgeted dossier |
| `ghydra analysis get-callgraph` | Get function call graph visualization data |
| `ghydra analysis get-dataflow` | Perform data flow analysis from an address |
| `ghydra analysis run` | Run analysis on the current program |
| `ghydra analysis status` | Get analysis status for the current program |
| `ghydra assert` | Assert facts about the binary and exit non-zero when one fails |
| `ghydra audit` | Show the mutations the plugin allowed, newest last |
| `ghydra classes list` | List classes and namespaces |
| `ghydra comments get` | Get a comment at a specified address |
| `ghydra comments set` | Set a comment at a specified address |
| `ghydra connections create` | Create an approved endpoint and prompt for credentials without echo |
| `ghydra connections inspect` | Inspect approved metadata; never print credential references or values |
| `ghydra connections remove` | Remove an endpoint and its credentials without contacting its server |
| `ghydra connections rotate` | Replace only credentials, preserving approved endpoint and grants |
| `ghydra connections update` | Replace all metadata and credentials (no old secret fields are retained) |
| `ghydra data create` | Define a new data item at a specified address |
| `ghydra data delete` | Delete data at a specified address |
| `ghydra data list` | List defined data items with optional filtering |
| `ghydra data list-strings` | List all defined strings in the binary |
| `ghydra data rename` | Rename a data item |
| `ghydra data search` | Search for data items by name |
| `ghydra data set-type` | Set the data type of a data item |
| `ghydra datatypes create-enum` | Create an enum datatype |
| `ghydra datatypes create-struct` | Create a struct datatype |
| `ghydra datatypes create-union` | Create a union datatype |
| `ghydra datatypes list` | List data types defined in the program |
| `ghydra datatypes search` | Search for data types by name |
| `ghydra evidence ledgers` | Every ledger that exists |
| `ghydra functions delete` | Delete a function |
| `ghydra functions get-containing` | Find the function containing the specified address |
| `ghydra functions get-next` | Get the next function after the given address (by memory order) |
| `ghydra functions get-prev` | Get the previous function before the given address (by memory order) |
| `ghydra functions search` | Search for functions by name |
| `ghydra instances capabilities` | Describe what this instance can do (capability negotiation) |
| `ghydra memory disassemble` | Disassemble instructions at an arbitrary address |
| `ghydra namespaces list` | List namespaces in the program |
| `ghydra project get-program` | Get program details by ID or current |
| `ghydra project get-project` | Get project details by name |
| `ghydra project info` | Get information about the currently open Ghidra project |
| `ghydra project list-files` | List files in the current Ghidra project |
| `ghydra project list-projects` | List projects visible to the plugin |
| `ghydra project open-file` | Open a file from the project in CodeBrowser |
| `ghydra project save-program` | Save the current program to the project (persists analysis) |
| `ghydra repositories checkin` | Publish saved changes from an exclusive checkout; save alone does not publish |
| `ghydra repositories checkout` | Create an explicit native local checkout; never force an existing checkout |
| `ghydra scalars search` | Search for occurrences of a scalar value (hex `0x…` or decimal) in instructions |
| `ghydra segments list` | List memory segments/blocks |
| `ghydra structs add-field` | Add a field to an existing struct |
| `ghydra structs create` | Create a new struct data type |
| `ghydra structs delete` | Delete a struct data type |
| `ghydra structs get` | Get detailed information about a specific struct |
| `ghydra structs list` | List all struct data types in the program |
| `ghydra structs update-field` | Update an existing field in a struct |
| `ghydra symbols exports` | List exported symbols |
| `ghydra symbols imports` | List imported symbols |
| `ghydra symbols list` | List all symbols in the program |
| `ghydra ui get-current-address` | Get the address currently selected in Ghidra's UI |
| `ghydra ui get-current-function` | Get the function currently selected in Ghidra's UI |
| `ghydra variables list` | List variables in the program |
| `ghydra x64dbg setup` | Find the x64dbg plugin's settings and write them down |
| `ghydra xrefs from` | Get cross-references from an address |
| `ghydra xrefs list` | List cross-references with filtering and pagination |
| `ghydra xrefs to` | Get cross-references to an address |

---

## Implementation Pattern

All command groups follow the same pattern:

1. **Create command group file** in `ghydra/cli/`
2. **Define Click group** with `@click.group('name')`
3. **Add commands** with `@group.command('command-name')`
4. **Use context** with `@click.pass_context` to access client and formatter
5. **Handle errors** with try/except and `GhidraError`
6. **Format output** using `formatter.format_*()` methods
7. **Page long output** using `should_page()` and `page_output()`
8. **Import and register** in `main.py`

## Output Formatting

The CLI supports two output modes:

### Default Mode (Rich Terminal Output)

- Tables with colored columns
- Syntax-highlighted code (C and assembly)
- Panels for detailed info
- Tree views for structured data
- Hex dumps for memory
- Auto-paging for long output

### JSON Mode (`--json` flag)

- Raw JSON output from API
- Pretty-printed by default
- Suitable for scripting and automation
- Can be piped to `jq` for processing

## Testing Against Running Ghidra

To test the CLI against a running Ghidra instance:

1. **Start Ghidra** with GhydraMCP plugin loaded
2. **Open a binary** in CodeBrowser
3. **Test basic commands**:
   ```bash
   ghydra instances list
   ghydra functions list --limit 10
   ghydra functions decompile --address <some_address>
   ```

4. **Test JSON output**:
   ```bash
   ghydra --json functions list | jq '.result[0]'
   ```

5. **Test error handling**:
   ```bash
   ghydra --port 9999 instances current  # Should fail gracefully
   ghydra functions get --name nonexistent  # Should show error
   ```

## API Endpoint Reference

Reference `bridge_mcp_hydra.py` for the exact endpoint patterns:

- **Functions**: `/functions`, `/functions/{address}`, `/functions/by-name/{name}`
- **Memory**: `/memory/{address}`
- **Data**: `/data`, `/data/strings`, `/data/{address}`
- **Structs**: `/structs`, `/structs/{name}`, `/structs/{name}/fields`
- **Xrefs**: `/xrefs`
- **Analysis**: `/analysis`, `/analysis/callgraph/{address}`, `/analysis/dataflow/{address}`
- **UI**: `/ui/current-address`, `/ui/current-function`
- **Comments**: `/comments/{address}`
- **Project**: `/project`, `/project/files`, `/project/open`
- **Instances**: `/plugin-version`, `/program`

## Tips for Implementation

1. **Copy existing patterns**: Use `instances.py` or `functions.py` as templates
2. **Check MCP bridge**: Reference `bridge_mcp_hydra.py` for exact parameter names and endpoint paths
3. **Test incrementally**: Implement one command at a time and test
4. **Handle mutual exclusivity**: Use Click's validation for mutually exclusive options (like `--name` vs `--address`)
5. **Use formatters**: Ensure `TableFormatter` has appropriate `format_*()` methods for each response type
6. **Page output**: Long listings should use paging for better UX
7. **Error messages**: Provide helpful error messages for common mistakes

## Development Workflow

```bash
# Make changes to code
# Reinstall in development mode
pip install -e .
asdf reshim  # If using asdf

# Test immediately
ghydra <command>

# Check help text
ghydra <group> <command> --help
```

## Architecture

```
ghydra/
├── __init__.py
├── cli/
│   ├── __init__.py
│   ├── main.py          # Main CLI group with global options
│   ├── instances.py     # ✅ Implemented (6 commands)
│   ├── functions.py     # ✅ Implemented (8 commands)
│   ├── memory.py        # ⏳ TODO (2 commands)
│   ├── data.py          # ⏳ TODO (6 commands)
│   ├── structs.py       # ⏳ TODO (6 commands)
│   ├── xrefs.py         # ⏳ TODO (1 command)
│   ├── analysis.py      # ⏳ TODO (4 commands)
│   ├── ui.py            # ⏳ TODO (2 commands)
│   ├── comments.py      # ⏳ TODO (2 commands)
│   └── project.py       # ⏳ TODO (3 commands)
├── client/
│   ├── __init__.py
│   ├── http_client.py   # ✅ HTTP client with connection pooling
│   ├── exceptions.py    # ✅ Custom exceptions
│   └── models.py        # ✅ Data models
├── formatters/
│   ├── __init__.py
│   ├── base.py          # ✅ Base formatter interface
│   ├── json_formatter.py    # ✅ JSON formatter
│   └── table_formatter.py   # ✅ Table formatter with rich
├── config/
│   ├── __init__.py
│   ├── config_manager.py    # ✅ Config file management
│   └── defaults.py      # ✅ Default configuration
└── utils/
    ├── __init__.py
    ├── pager.py         # ✅ Output paging
    └── validators.py    # ✅ Input validation
```

## Contributing

When implementing remaining command groups:

1. Follow the established patterns in `instances.py` and `functions.py`
2. Add appropriate formatters to `table_formatter.py` if needed
3. Update this README with usage examples
4. Test against running Ghidra instance
5. Ensure help text is clear and includes examples

## License

Same as GhydraMCP project.

## Reproducible runbooks and diffs (R6)

A runbook is a sequence of API calls with a digest of every answer: recording it
turns a session into a file that can be versioned, and replaying it says what
changed.

```bash
ghydra runbook record -s steps.json -o sample.ghydrarb.jsonl
ghydra runbook replay sample.ghydrarb.jsonl                  # what moved
ghydra runbook replay sample.ghydrarb.jsonl --fail-on-change # CI gate
ghydra runbook show sample.ghydrarb.jsonl                    # no calls made
ghydra analysis diff --a-port 8192 --b-port 8193
```

`steps.json` is a list (or `{"steps": [...]}`) of
`{"endpoint": "...", "method": "GET|POST|PATCH|PUT|DELETE", "params": {...}, "payload": {...}}`.

`ghydra analysis diff` compares two instances on the program fingerprint, the
functions (by address; a rename is reported as a rename), the imports and the
defined strings. `--no-strings` skips the last comparison, and `--a-host`/
`--b-host` reach instances on another machine. A listing that could not be read
to its end is reported as a floor, never as a removal.

## Source-to-sink hypotheses (R5)

```bash
ghydra analysis taint --source recv --sink system
ghydra analysis taint -s ReadFile -t WinExec --max-depth 4
```

Composes the references to both names, the pcode of the functions that call
them and the call graph, and reports candidate flows with a confidence —
`direct` (both calls in one function, sink after source), `reachable` (a call
path connects them) or `weak` (the sink precedes the source, or the bounded
search gave up). Every hypothesis carries its evidence addresses.

This is a **lead generator, not a verdict**: branches are not modelled and a
"nothing found" answer is not evidence of safety. The text answer says both
things.

## Mission mode (R8)

```bash
ghydra mission start -g "does data from recv reach system?"
ghydra mission start -g "what does this binary do" --max-calls 20 -o dossier.md
ghydra mission resume ~/.ghydra/missions/m1234.json --max-calls 200
ghydra mission show ~/.ghydra/missions/m1234.json     # reads, calls nothing
```

A mission runs a plan — program fingerprint, capability leads, source-to-sink
hypotheses, address context — against a **hard budget** (calls, tokens,
wall-clock) and produces a dossier where every finding has an ID (`EV-0001`),
the evidence behind it and a status.

Three promises the tests enforce:

- **It asks nothing.** A doubt becomes an `unknown` finding with its reason.
- **The budget wins.** When it runs out the mission stops, records which steps
  were skipped, and keeps what it already learned.
- **The evidence is re-read.** Before a conclusion is kept, each evidence
  request is repeated and its digest compared; a finding whose evidence moved
  is `unverified` and the command exits 1.

The state is checkpointed after every step, and `resume` keeps what was spent
while allowing the limits to be raised.

O mesmo plano existe como tool no bridge (mission_start), sem checkpoint — o bridge é stateless; 
esume é da CLI.

## Decompile cache (I11)

```bash
ghydra functions decompile --address 0x401000 --cache
ghydra functions decompile -n main --cache --max-age 3600
ghydra cache stats        # entries, bytes, programs, age
ghydra cache path         # the directory
ghydra cache clear        # after editing a program the cache cannot see
```

The cache is **opt-in** and keyed on the program's identity (programId, path,
language, image base, creation date, reported statistics), so a different
binary never reads another one's answer. It is bounded at 50 MB (oldest
evicted), expires after `--max-age` seconds (default 24 h; `0` forces a fresh
answer) and cannot break a call — a disk failure costs a re-decompile.

When an answer comes from the cache the CLI says so on **stderr**, so the
answer on stdout stays parseable.

The server exposes no modification counter, which is why the cache is opt-in:
a rename does not change the identity it can see. `ghydra cache clear` exists
for that case.

## Fleet queries (R7)

```bash
ghydra fleet overview --ports 8192,8193
ghydra fleet has-function main --ports 8192,8193
ghydra fleet has-import CreateFileW --ports 8192,8193
ghydra fleet has-string /api/v1 --ports 8192,8193
ghydra fleet xrefs-to strlen --ports 8192,8193
```

One question, several instances, merged **by file identity** (the program's
`programId`, falling back to its path) — not by port. Two CodeBrowsers with the
same binary open are one row with both ports listed; two binaries that only
share a name in different projects stay separate rows.

A port that does not answer is reported as `unreachable` instead of being
dropped, because "not present" and "not asked" are different answers. An
absence for an import or a string is only claimed when the listing was read to
its end (`complete: false` marks the ones that were truncated).

The same question exists on the bridge as `fleet_query(kind, ports, target)`.\n

## BSim (R1)

```bash
ghydra bsim status        # is a signature query possible, and against which DB
ghydra bsim ingest        # generate signatures for the open program and insert them
ghydra bsim query         # which stored functions look like this one
ghydra bsim overview      # bounded address page, ranked within that page
ghydra bsim batch-query   # explicit sources, repeated --address ENTRY
ghydra bsim apply-names   # name a function after its best match (dry run by default)
ghydra bsim diff          # what changed between two versions, paired by signature
ghydra --json bsim status
ghydra --port 8192 bsim compare-match MATCH_ID --profile corpus \
  --reference-profile repository-reader --reference-port 8193
ghydra --port 8192 bsim prepare-apply MATCH_ID --profile corpus \
  --reference-profile repository-reader --reference-port 8193
ghydra --port 8192 bsim apply-match MATCH_ID --profile corpus --apply-token TOKEN
```

```bash
ghydra --json bsim overview --profile corpus --max-functions 50 --max-matches 1
ghydra --json bsim batch-query --profile corpus \
  --address 'ram::0x1000' --address 'ram::0x2000' --max-matches 3
```

Follow overview `next_offset` with `--expected-program SOURCE_PROGRAM_ID`,
`--expected-modification SOURCE_MODIFICATION` and the same filters. Next includes
both guards. The opaque ID identifies the exact open Program instance, not its
name/path; reopening or switching programs and source changes refuse continuation.
Ranking is page-local; skips, failures, pagination and candidate caps remain incomplete.
Each candidate's match ID targets its own source function for compare/prepare/apply.
Neither command applies changes. Bounds are 100 sources, 1..10 matches per source
and at most 200 candidate slots per request. See [BSim](GHYDRA_BSIM.md) for scope.

`bsim query` accepts exact server-side `--executable`, `--architecture` and
`--compiler` filters, plus repeatable `--category NAME=VALUE`. Predicates combine
with AND before `--max-matches`; duplicate category names are refused.

```bash
ghydra --json bsim query --profile corpus --name decode_packet \
  --executable libcodec.so --compiler gcc --category Library=codec
```

Use the query result's `available_categories` for legal category names.
`result.filters` records the search scope; no matches in that scope does not
prove absence from the corpus. Invalid or unsupported filters never fall back
to an unfiltered query.


> See [BSim](GHYDRA_BSIM.md) for setup and selected-match comparison. It verifies
> reference MD5/address, keeps both active programs unchanged, and reports an
> unapplied code/signature/type preview. Truncated evidence is not equality.
> Signature/type changes require the separate explicit prepare/apply commands.
> Review the prepared preview before using its token. Conflicts and stale tokens
> are refused; failed writes roll back. No save or repository publication occurs.

`compare-match` also shows paired native instruction addresses, raw bytes and
operands, with insertions/deletions/changes. Unmatched rows against an incomplete
capture remain unknown/unobserved, not observed differences. Capture is capped at
1000 instructions per function independently of `--max-code-lines`. Gaps or
truncation are incomplete; different languages are not comparable. This listing
alignment is not proof of
equivalent behavior or the UI's native CodeDiffPlugin correlation.

### The digital twin (R2)

A snapshot of a binary that answers questions with no Ghidra running — measured
359x-8337x faster than the live API for the facts it holds
(`scripts/bench_twin.py`).

```bash
ghydra twin build --name app-1.2      # snapshot the instance's program
ghydra twin query app-1.2.json --kind functions --match str
ghydra twin query app-1.2.json --kind function --match 0x140001010
ghydra twin diff app-1.1.json app-1.2.json   # the analysis_diff shape, offline
```

The snapshot records its provenance (the executable md5, the source instance and
the time) so a stale twin can be recognised instead of trusted, and it says when
it is not complete — a capped snapshot, or one shorter than the API's own count,
is marked `functions_complete: false`, because a diff over it would otherwise
report phantom removals. It cannot decompile, read memory, or see a change made
after it was taken.

BSim is a Ghidra **feature**, not a plugin API, so the plugin discovers it by
loading the class — a build may ship without it, and `available: false` is a
normal answer, not an error. The signature database is configuration
(`-Dghidra.bsim.database=<path>` on the Ghidra side, or the
`GHYDRA_BSIM_DATABASE` environment variable); `ready` is true only when the
engine is present *and* a database is named, and `reason` says what is missing
otherwise.

## Worker connections and native repositories

`ghydra connections list` reads the selected worker's safe profile catalog.
Human-only provisioning uses `ghydra connections --directory <private-store>`
under the isolated worker identity; no credential setup is exposed through MCP.
See [worker setup and security boundaries](GHYDRA_CONNECTIONS.md).

```sh
ghydra repositories status --profile team-repository
ghydra repositories list-files --profile team-repository --path / --offset 0 --limit 100
ghydra repositories open --profile team-repository --path /samples/program
```

Repository checkout and check-in are explicit; saving a program does not publish
a version. See [native repository operations](GHYDRA_REPOSITORIES.md) and
[repository-backed headless sessions](GHYDRA_HEADLESS.md#native-ghidra-server-repository-workers).

