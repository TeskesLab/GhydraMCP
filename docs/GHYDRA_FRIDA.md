# Frida Dynamic Instrumentation & Process Capture

GhydraMCP integrates with [Frida](https://frida.re/) (`frida_*` MCP tools and `ghydra frida ...` CLI commands) as an **opt-in** dynamic analysis backend across Windows, Linux, macOS, Android, and iOS.

## Opt-In & Safety Guardrails

Frida tools are disabled by default (`FRIDA_DISABLED`). Enable them with:

- Environment variable: `GHYDRA_FRIDA=1`
- Config file (`~/.ghydra/config.json`): `{"frida": {"enabled": true, "device": "local"}}`

Guardrails enforced before any attach/spawn:
- **Remote & USB opt-in:** Remote endpoints require `allow_remote: true` (`GHYDRA_FRIDA_ALLOW_REMOTE=1`); USB devices require `allow_usb: true` (`GHYDRA_FRIDA_ALLOW_USB=1`).
- **Custom script opt-in:** Arbitrary JS evaluation (`frida_script`) requires `allow_custom_script: true` (`GHYDRA_FRIDA_ALLOW_CUSTOM_SCRIPT=1`).
- **Safe parameterized capture agent:** `frida_capture` uses JSON configuration passed into a fixed instrumentation script rather than interpolating arbitrary code.

## Tools & CLI Commands

| MCP Tool | CLI Command | Purpose |
| --- | --- | --- |
| `frida_status` | `ghydra frida status` | Inspect config & Python `frida` bindings readiness |
| `frida_processes` | `ghydra frida processes` | List running processes on the selected Frida device |
| `frida_modules` | `ghydra frida modules <TARGET>` | Enumerate loaded modules and runtime ASLR base addresses |
| `frida_capture` | `ghydra frida capture <TARGET> --hooks ...` | Record hooks (`export:`, `symbol:`, `module!sym`, `rva:`, `0x...`) + optional Stalker coverage into `~/.ghydra/frida/captures/` |
| `frida_captures` | `ghydra frida captures` | List saved process scenario captures |
| `frida_compare` | `ghydra frida compare <CAP_A> <CAP_B>` | Compare two scenario captures (unique hooks, count deltas, retval/arg diffs, coverage diff) |
| `frida_correlate` | `ghydra frida correlate <CAPTURE_ID>` | Map runtime hook RVAs & Stalker blocks back to Ghidra static addresses/comments |
| `frida_dump_memory` | `ghydra frida dump-memory <TARGET> --address ... --size ...` | Dump runtime process memory regions cleanly to disk |
| `frida_script` | `ghydra frida script <TARGET> --code ...` | Run custom analyst JS (requires `allow_custom_script`) |
