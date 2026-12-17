# Deep Binary Triage & Firmware Extraction (`triage_*`)

GhydraMCP ships five standalone local triage tools that combine fast built-in executable header parsing with optional deep reverse-engineering backends:

| Tool / CLI command | Backend | Purpose |
| --- | --- | --- |
| `triage_status` / `ghydra triage status` | Built-in | Inspect availability of `lief`, `capa`, `floss`, `unblob`, and `binwalk`. |
| `triage_layout` / `ghydra triage layout` | `lief` (or built-in ELF/PE/Mach-O/DEX header parser) | Inspect architecture, entry point, sections, libraries, rpaths, overlays, and mitigations (`nx`, `pie`, `canary`, `relro`, `aslr`, `cfg`). |
| `triage_capa` / `ghydra triage capa` | Mandiant `capa -j` | Detect malware/software capabilities, namespaces, MBC behaviors, and MITRE ATT&CK tactics. |
| `triage_floss` / `ghydra triage floss` | FLARE `floss -j` | Recover decoded, stack, tight, and static strings from obfuscated executables. |
| `triage_extract` / `ghydra triage extract` | `unblob` / `binwalk` | Safely unpack nested firmware images and archives, skipping symlinks and traversal paths while surfacing discovered ELF/PE/Mach-O/DEX binaries. |

## Optional Installation

All five tools work without adding mandatory dependencies to the base install:

```bash
pip install "ghydramcp[triage]"
```

For firmware extraction, install [`unblob`](https://unblob.org/) or `binwalk` on `PATH`.

## Extraction Safety Guarantees

- Rejects symlink `output_dir` targets and top-level `/` or `~` extraction roots (`TRIAGE_UNSAFE_PATH`).
- Walks extracted files with `followlinks=False`, skips symlinks (`symlinks_skipped`), and verifies `realpath` containment inside the extraction root before reading header magic bytes (`unsafe_entries`).
- Bounds all timeouts (`timeout_sec <= 600s`) and returned record lists (`MAX_TRIAGE_ITEMS`, `MAX_EXTRACT_FILES`).
