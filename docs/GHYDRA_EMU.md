# CPU Micro-Emulator Sandbox (`emu_*`)

GhydraMCP embeds an **opt-in** Unicorn/Qiling micro-emulator sandbox (`emu_*` MCP tools and `ghydra emu ...` CLI commands) to execute obfuscated functions or crypto/string-decoding routines safely in memory without running untrusted binaries on the host OS.

## Opt-In & Caps

Disabled by default (`EMU_DISABLED`). Opt in via:
- `GHYDRA_EMU=1`
- `~/.ghydra/config.json`: `{"emu": {"enabled": true, "max_steps": 100000, "timeout_sec": 10.0}}`

Every emulation enforces strict hard limits (`MAX_EMU_STEPS = 100000`, `MAX_EMU_TIMEOUT_SEC = 10.0`, `MAX_EMU_CODE_BYTES = 1 MiB`) and scans dirty/output heap buffers for ASCII and UTF-16LE decoded strings.

## Tools & CLI Commands

| MCP Tool | CLI Command | Purpose |
| --- | --- | --- |
| `emu_status` | `ghydra emu status` | Inspect config & Unicorn/Qiling/Capstone readiness |
| `emu_run` | `ghydra emu run --code-hex ... --arch ... --base ...` | Execute raw machine-code hex bytes in an isolated VM |
| `emu_function` | `ghydra emu function <ADDRESS>` | Pull arch + slice from Ghidra, emulate, and optionally write comment |
| `emu_trace_values` | `ghydra emu trace-values <ADDRESS>` | Record step-by-step register transitions across a function slice |
