# Maintenance & Codegen Scripts (`scripts`)

## Overview
Build, version-consistency, doc/contract codegen, drift guards, benchmarking, and Ghidra instance setup scripts.

## Interface
<details>
<summary>Expand interface (30 items)</summary>

- [scripts/__init__.py] Empty package marker enabling `scripts.*` imports
- [scripts/bench_kuna.py:main] CLI benchmarking Kuna CLI commands and export flow with `--binary` (repeatable), `--repeat` (default 3), `--with-export`
- [scripts/bench_kuna.py:resolve_install,find_kuna,kuna_version,run,median,first_function,count_functions,measure,measure_export,human_size,default_binaries] Kuna binary discovery, command timing, and export helpers
- [scripts/bench_twin.py:main] CLI benchmarking live Ghidra HTTP API vs in-memory/on-disk twin snapshots with `--port` (8192), `--host` (127.0.0.1), `--rounds` (20), `--binary`
- [scripts/bench_twin.py:timed,report] Benchmark timing and median/p95 reporting helpers
- [scripts/build_extension.py:main] Maven-less Ghidra extension builder CLI with `--ghidra-home` (required), `--out` (`build/extension`), `--work`, `--keep-work`
- [scripts/build_extension.py:BuildError,RUNTIME_JARS,COMPILE_ONLY_JARS,M2,ghidra_version,find_jar,compile_sources,merge_jar,assemble] Extension compilation, uberjar merging, and packaging helpers/constants
- [scripts/check_doc_commands.py:main] CLI checker validating documented `ghydra ...` commands in root `*.md`, `docs/*.md`, and `examples/**/*.sh` against Click CLI tree
- [scripts/check_doc_commands.py:GLOBAL_FLAGS,COMMAND,scan,problems_in] Command fence parser and Click CLI validator
- [scripts/check_docs.py:main] Static documentation drift guard CLI with `--report` flag
- [scripts/check_docs.py:bridge_surface,route_count,documented_counts,compare_counts,version_copy_ok,catalogue_problems,duplicate_heading_problems,documented_commands_problems,runner_flags_problems,x64dbg_vocabulary_problems,cheatsheet_current_problems,errors_current_problems,index_current_problems,index_link_problems,broken_link_problems,egm_contract_problems,INDEXED_DOCUMENTS,REPEATING_HEADINGS_ALLOWED] AST/regex/generator-based doc and EGM consistency checks
- [scripts/check_egm_contracts.py:main] CLI checking EGM `README.md` presence, required headings, relative links, code fences, and `[file:symbol]` citations with `--report`
- [scripts/check_egm_contracts.py:DEFAULT_IGNORE_DIRS,CODE_EXTS,PEANUTS_HEADINGS,INTERMEDIATE_HEADINGS,ROOT_HEADINGS,discover_contract_dirs,check_all] Directory pruning (`.egmignore`-aware) and contract verification helpers
- [scripts/gen_cheatsheet.py:main] CLI generating/checking `docs/GHYDRA_CHEATSHEET.md` from Click CLI help with `--check`
- [scripts/gen_cheatsheet.py:MOST_USED,PREAMBLE,DOCUMENT,render] Cheat sheet Markdown renderer and pinned high-frequency command list
- [scripts/gen_contract.py:CONTRACT_VERSION,NAME_PATTERN,RESERVED_PARAMETERS,TOOLS_DOCUMENT,ERRORS_DOCUMENT] Constants defining contract schema v1, snake_case tool naming regex, reserved MCP parameter ('arguments',), and output paths contract/tools.json and contract/error-codes.json
- [scripts/gen_contract.py:collect_tools,collect_errors,render_tools,render_errors,main] Public functions and CLI (--check) generating/verifying contract/tools.json from bridge_mcp_hydra.py and contract/error-codes.json from Java/Python sources
- [scripts/gen_core.py:CORE_MODULES,CORE_RENAMES,BEGIN,END] Ordered tuple of 14 ghydra/core/*.py modules, per-module public-to-private bridge rename map, and marker templates for bridge_mcp_hydra.py
- [scripts/gen_core.py:main] CLI entry point (--check) regenerating or verifying spliced core module regions inside bridge_mcp_hydra.py
- [scripts/gen_errors_doc.py:DOMAIN_PREFIXES,NOT_CODES,DOCUMENT,collect_java,collect_python,render,main] Public constants, Java/Python error extractors, Markdown renderer, and CLI (--check) targeting docs/GHYDRA_ERRORS.md
- [scripts/gen_toc.py:INDEXED,BEGIN,END,build_toc,apply,main] Indexed docs mapping (10 docs/*.md files with depths 2 or 3), <!-- toc -->/<!-- /toc --> markers, TOC builder/applicator, and CLI (--check)
- [scripts/gen_tools_doc.py:REQUEST_VERBS,GROUP_ORDER,GROUP_TITLE,DOCUMENT,collect,render,main] Request verb list, workflow group ordering/titles, AST+runtime tool collector, Markdown renderer, and CLI (--check) targeting docs/GHYDRA_TOOLS.md
- [scripts/gen_x64dbg_vocabulary.py:CONTRACT_VERSION,DEFAULT_REPO,REPO_ENV,NAME_PATTERN,DOCUMENT] Constants configuring x64dbg vocabulary generation and validation against contract/x64dbg-vocabulary.json
- [scripts/gen_x64dbg_vocabulary.py:repository,depascalize,proposed,collect,render,check,mapping_only,differs_only_in_provenance,check_rendered,main] Functions and CLI (`--check`) to generate or validate the x64dbg tool rename table
- [scripts/make_uberjar.py:SKIP_PREFIXES,main] CLI `<classes-dir> <lib-dir> <out.jar>` merging compiled classes and dependency jars into one uberjar without Maven
- [scripts/prepare_ghidra_instance.py:EXTENSIONS,EXTENSION,NAME,ENCODED_NAME,DEFAULT_EXTENSION_NAME] XML element/attribute constants and default extension name (`Ghydra`)
- [scripts/prepare_ghidra_instance.py:seed_extension,user_directory,project_state,http_get,instances_with_a_program,send_ghidra_go,main] Functions and CLI (`--ghidra-home`, `--project`, `--binary`, `--extension`, `--port`, `--last-port`, `--no-start`) to suppress extension dialogs and open a binary via GhidraGo
- [scripts/prepare_release.py:ROOT,CHANGELOG,UNRELEASED_RE,SECTION_RE,split_unreleased,prepare,main] Functions and CLI (`--version`, `--date`, `--dry-run`) to promote CHANGELOG.md Unreleased notes and sync release version constants
- [scripts/release_notes.py:ROOT,CHANGELOG,extract,main] Functions and CLI (`--version`, `--out`) to extract a version's release notes from CHANGELOG.md
- [scripts/version.py:ROOT,LOCATIONS,API_LOCATIONS,VERSION_RE,normalize,read_version,read_api_version,write_version,check,main] Version management functions and CLI (`--get`, `--check [--expect X.Y.Z]`, `--set X.Y.Z`) across the 5 version files and 2 API version files

</details>

## Invariants
<details>
<summary>Expand invariants (27 items)</summary>

- [scripts/bench_kuna.py:find_kuna,resolve_install] Resolves Scoop shims (`shims/<exe>`) to `apps/<app>/current/<exe>`; checks `GHYDRA_KUNA_BINARY`, `PATH`, then `~/scoop/apps/kuna/current/kuna.exe` on Windows
- [scripts/bench_kuna.py:run] Decodes subprocess stdout/stderr as UTF-8 (`errors="replace"`), raises `RuntimeError` on non-zero exit code (default timeout 1800s)
- [scripts/bench_kuna.py:measure,measure_export] Requires `summary.entry.name` in JSON summary to select decompile target; requires first `ghydra.kuna.export` call to have falsy `reused` and subsequent repeats to have truthy `reused`
- [scripts/bench_twin.py:main] Runs `rounds` live HTTP calls, 200 in-memory twin queries, and 20 disk reload+overview queries; reports median and p95 latencies in ms
- [scripts/build_extension.py:ghidra_version,RUNTIME_JARS,COMPILE_ONLY_JARS,compile_sources,assemble] Requires `Ghidra/application.properties` (`application.version=`) and `lib/*.jar`; merges `RUNTIME_JARS` (Javalin 6.3.0, Jetty 11.0.23 incl. websocket jars, Kotlin stdlib 1.9.25, SLF4J, annotations) while excluding `COMPILE_ONLY_JARS` (Gson 2.10.1); compiles all `src/main/java/**/*.java` with `-nowarn -encoding UTF-8`; substitutes `${ghidra.version}` in `extension.properties`
- [scripts/check_doc_commands.py:scan,problems_in,GLOBAL_FLAGS] Only inspects Markdown triple-backtick code fences (or all lines for `.sh` via `scan.everything`); strips pipeline/redirect tails (`|`, `&&`, `;`, `>`, `<`) and verifies group, subcommand, and options against `ghydra.cli.main.cli` plus `GLOBAL_FLAGS`
- [scripts/check_docs.py:compare_counts,bridge_surface,version_copy_ok] `README.md` (`**N tools in M namespaces**`), `AGENTS.md` (`N MCP tools in M namespaces`), and `FORMATTERS` dict length must equal AST `@mcp.tool` count in `bridge_mcp_hydra.py`; `ghydra/x64dbg.py` must contain `"version": __version__` and no `"version": "3."`
- [scripts/check_docs.py:duplicate_heading_problems,INDEXED_DOCUMENTS,REPEATING_HEADINGS_ALLOWED] Headings (`level >= 2`) outside `<!-- toc -->...<!-- /toc -->` in `INDEXED_DOCUMENTS` (excluding `CHANGELOG.md`) must be unique per `(level, title, parent)`
- [scripts/check_docs.py:main,catalogue_problems,cheatsheet_current_problems,errors_current_problems,index_current_problems,x64dbg_vocabulary_problems,runner_flags_problems,index_link_problems,broken_link_problems,egm_contract_problems] Enforces `scripts/version.py --check`, exact match of generated docs (`GHYDRA_TOOLS.md`, `GHYDRA_CHEATSHEET.md`, `GHYDRA_ERRORS.md`, `gen_toc.INDEXED`, `contract/x64dbg-vocabulary.json` or consistency check), `run_tests.SUITES` coverage in `docs/TESTING.md`, root `*.md` CLI command validity, local link resolution across tracked `*.md` files, and EGM contract checks via `check_egm_contracts.check_all`
- [scripts/check_egm_contracts.py:discover_contract_dirs,check_all] Reads `.gitignore` and `.egmignore` (preserving root-anchored rules), prunes hidden/test/virtualenv/ignored trees bottom-up, matches non-nested `[file:symbol]` citations, splits multi-citation brackets on `;`/`,`, and requires every non-trivial symbol token (len >= 3) to appear in the cited `.py`/`.java`/`.sh` file
- [scripts/gen_cheatsheet.py:render,main] Raises `SystemExit` if any command in `MOST_USED` is missing from `ghydra.cli.main.cli`; escapes `|` in help summaries; `--check` exits 1 when `docs/GHYDRA_CHEATSHEET.md` differs from `render()`
- [scripts/gen_contract.py:collect_errors,NAME_PATTERN] Tool vocabulary pattern is ^[a-z][a-z0-9]*(_[a-z0-9]+)+$; error envelope requires code pattern ^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$, success_field 'success', and required_on_failure ['success', 'error.code', 'error.message']; Java error entries take precedence over Python entries on code collisions
- [scripts/gen_contract.py:main,scripts/gen_core.py:main,scripts/gen_errors_doc.py:main,scripts/gen_toc.py:main,scripts/gen_tools_doc.py:main] Passing --check returns exit code 1 when any generated output differs from its on-disk file
- [scripts/gen_core.py:_source_of,_rename,_unresolved_imports,_region,_splice] Generated core regions strip top-level Import/ImportFrom/Expr nodes and function type annotations, embed a 16-char SHA-256 hex digest of unparsed code, abort with SystemExit if an unmapped/unavailable imported name is used, require matching END markers or 'def safe_get(' insertion anchor, and emit regions in CORE_MODULES order
- [scripts/gen_errors_doc.py:collect_java,collect_python,_families,render] Codes in NOT_CODES are ignored; Java HTTP status is matched from the preceding 400-char window via ctx.status(...) or ConnectionException/RepositoryException; Java entries shadow Python entries on duplicate codes; codes group by first underscore token in DOMAIN_PREFIXES or 'generic' (ordered last)
- [scripts/gen_toc.py:_headings,_anchor,apply] Collects Markdown headings levels 2..depth outside <!-- toc -->..<!-- /toc --> blocks, slugifies anchors by lowercasing and stripping '*_ and non-[\w\s-], and raises SystemExit if markers are absent
- [scripts/gen_tools_doc.py:collect,_parameters_of,_reachable_requests,_cli_paths,render] Includes only top-level FunctionDef nodes decorated with 'tool', excludes 'self' and 'port' parameters (marking required ones with '*'), bounds static helper request counting to depth=4 with cycle tracking, raises SystemExit if ghydra.cli.main.cli cannot be imported, and classifies routes as local, route by argument, composed, or literal METHOD /endpoint
- [scripts/gen_x64dbg_vocabulary.py:check] Requires exactly 80 tools, unique `proposed` names matching `^[a-z][a-z0-9]*(_[a-z0-9]+)+$` with `x64dbg_` prefix, and zero `collisions_with_ghydra`
- [scripts/gen_x64dbg_vocabulary.py:mapping_only,differs_only_in_provenance] Staleness comparisons ignore `source` and `generated_by` provenance fields
- [scripts/gen_x64dbg_vocabulary.py:repository,collect] Requires `src/mcp/tools.zig` under `X64DBG_REPO` or `../x64dbg-mcp-server`; truncates parsed tool descriptions to 160 chars
- [scripts/make_uberjar.py:main,_skip,_merge_services] Requires 3 positional args (`len(argv) == 4`); `<classes-dir>` entries take precedence over dependency jars; strips `META-INF/MANIFEST.MF` and `.SF`/`.RSA`/`.DSA`/`.EC` signatures; concatenates `META-INF/services/*` entries with blank lines removed
- [scripts/prepare_ghidra_instance.py:user_directory,project_state] `user_directory` requires `APPDATA` env var with `ghidra/ghidra_*` dirs; `project_state` requires a `.gpr` path with an existing `<name>.rep/projectState` file
- [scripts/prepare_ghidra_instance.py:instances_with_a_program,main] Probes `http://127.0.0.1:<port>/program` in parallel (up to 16 workers, 3s timeout) for HTTP 200; polls up to 30 times at 4s intervals
- [scripts/prepare_ghidra_instance.py:_jdk,send_ghidra_go] Uses `ghydra.launcher.find_java_home` with `JAVA_HOME` fallback and joins classpath jars with `;`
- [scripts/prepare_release.py:split_unreleased,prepare] Requires non-empty `## [Unreleased]` in `CHANGELOG.md`, no existing `## [<version>]` heading, valid `VERSION_RE` syntax, `version.check(version) == 0`, and non-empty `release_notes.extract` post-write
- [scripts/release_notes.py:extract,main] Strips leading `v` from `--version` and exits 1 if `CHANGELOG.md` is missing or the `## [<version>]` body is empty
- [scripts/version.py:VERSION_RE,LOCATIONS,API_LOCATIONS,write_version,check] Release version must match `^\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?$` and agree across all 5 `LOCATIONS`; `API_VERSION` and `REQUIRED_API_VERSION` must agree in `check()` and are untouched by `write_version()`; `write_version()` validates `count == 1` for all 5 targets before writing any file

</details>

## Side Effects
<details>
<summary>Expand side effects (18 items)</summary>

- [scripts/bench_kuna.py:run,measure_export] Spawns `kuna` subprocesses; `measure_export` sets `os.environ["GHYDRA_KUNA"] = "1"` (via `setdefault`), creates and cleans up temp dir `ghydra-bench-kuna-*`, invokes `ghydra.kuna.export` writing export artifacts there, and prints tables/status to stdout/stderr
- [scripts/bench_twin.py:main] Sends HTTP GET requests to `host:port` (`/program`, `/functions`, and twin-building endpoints); creates temp dir `ghydra-twin-bench-*` (left on disk) and writes/reads `twin.json` via `ghydra.twin`
- [scripts/build_extension.py:compile_sources,merge_jar,assemble,main] Runs `javac` and `scripts/make_uberjar.py` subprocesses; creates build directories (`--work` or temp `ghydra-extension-*`), copies dependency jars, writes compiled classes and `Ghydra.jar`, deletes and recreates `--out` (`extension.properties`, `Module.manifest`, `ghidra_scripts/`, `lib/Ghydra.jar`), and removes temp work dir unless `--work` or `--keep-work` is specified
- [scripts/check_doc_commands.py:_tree,_documents,main] Prepends `ROOT` to `sys.path`, imports `ghydra.cli.main.cli`, reads `*.md`, `docs/*.md`, and `examples/**/*.sh`, writes diagnostics to stderr/stdout
- [scripts/check_docs.py:_load_script,main,broken_link_problems,egm_contract_problems] Prepends `ROOT` to `sys.path` and dynamically imports/executes `gen_tools_doc.py`, `check_doc_commands.py`, `run_tests.py`, `gen_x64dbg_vocabulary.py`, `gen_cheatsheet.py`, `gen_errors_doc.py`, `gen_toc.py`, `check_egm_contracts.py`; spawns `scripts/version.py --check` and `git ls-files *.md` subprocesses; reads repository docs/sources and writes report/errors to stdout/stderr
- [scripts/check_egm_contracts.py:check_all,main] Walks the repository tree, reads `.egmignore`, `README.md` contracts, and cited source files, and prints verification counts/failures to stdout/stderr
- [scripts/gen_cheatsheet.py:_tree,main] Prepends `ROOT` to `sys.path`, imports `ghydra.cli.main.cli`, and overwrites `docs/GHYDRA_CHEATSHEET.md` on disk unless `--check` is passed or content is unchanged
- [scripts/gen_contract.py:collect_tools,collect_errors,main] Mutates sys.path (inserts ROOT), sets GHYDRA_MCP_OUTPUT='json' if unset, imports bridge_mcp_hydra, dynamically executes scripts/gen_errors_doc.py, creates contract/ directory, and writes contract/tools.json and contract/error-codes.json when not --check
- [scripts/gen_core.py:_bridge_imports,main] Caches bridge module-level imports on _bridge_imports._cached and overwrites bridge_mcp_hydra.py in place when changed and not --check
- [scripts/gen_errors_doc.py:collect_java,collect_python,main] Reads Java/Python source trees and overwrites docs/GHYDRA_ERRORS.md when changed and not --check
- [scripts/gen_toc.py:main] Reads and overwrites each stale Markdown file listed in INDEXED when not --check
- [scripts/gen_tools_doc.py:_cli_paths,_groups,main] Mutates sys.path (inserts ROOT), sets GHYDRA_MCP_OUTPUT='json' if unset, imports ghydra.cli.main and bridge_mcp_hydra, and overwrites docs/GHYDRA_TOOLS.md when changed and not --check
- [scripts/gen_x64dbg_vocabulary.py:_commit,collect,render,main] Runs `git -C <repo> rev-parse --short HEAD`, reads `src/mcp/tools.zig`, `src/core/mcp_server.zig`, `contract/tools.json`, and `contract/x64dbg-vocabulary.json`, and overwrites `contract/x64dbg-vocabulary.json` when run without `--check` against a present repo
- [scripts/make_uberjar.py:main] Reads `<classes-dir>` and `<lib-dir>/*.jar` and writes/overwrites `<out.jar>`
- [scripts/prepare_ghidra_instance.py:seed_extension,http_get,send_ghidra_go,_console_input] Mutates `FrontEndTool.xml` and `<project>.rep/projectState` XML files, sends HTTP GETs to `127.0.0.1:{port..last_port}/program`, opens `CONIN$` on Windows (`os.name == "nt"`), appends to `<tempdir>/ghydra-go.log`, and spawns `ghidra.Ghidra ghidra.GhidraGo` subprocess (120s timeout)
- [scripts/prepare_release.py:prepare] Rewrites `CHANGELOG.md` and the 5 version files via `version.write_version` unless `--dry-run` is set
- [scripts/release_notes.py:main] Reads `CHANGELOG.md` and, when `--out` is provided, writes the extracted notes file
- [scripts/version.py:write_version,main] Rewrites modified files among the 5 `LOCATIONS` in place when `--set` is passed

</details>

## Verification
- Run: `python3 run_tests.py --docs --contract --runner`
