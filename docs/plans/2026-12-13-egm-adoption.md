# Introducing the Elephant-and-Goldfish Model (EGM) for Directory Contracts and Automated Verification

**Status:** Phases 1–2 landed; remaining phases proposed

## Executive Summary

GhydraMCP already enforces cross-cutting invariants through [`AGENTS.md`](../../AGENTS.md), cross-runtime contracts in [`contract/`](../../contract/README.md), and automated drift guards in [`scripts/check_docs.py`](../../scripts/check_docs.py). What is missing is the **middle layer** between the repository-wide agent guide and individual files: **per-directory contracts** that state the exact public interface, invariants, side effects, and verification command of each Python package and Java subsystem.

The **Elephant-and-Goldfish Model (EGM)** organizes that middle layer into two artifacts:

- **Peanuts (leaf/package contracts):** concise `README.md` files inside code directories documenting `Overview`, `Interface`, `Invariants`, `Side Effects`, and `Verification`, with every entry grounded by `[file:symbol]` citations.
- **Hay (blueprints):** parent/root `README.md` indexes (`Intermediate Blueprint` and `Repository Root Blueprint`) rolling up system boundaries, global invariants, and global side effects.

Because `bridge_mcp_hydra.py` spans 16,107 lines and the codebase spans two runtimes (Java inside Ghidra + Python CLI/bridge) with strict EDT, transaction, locking, and security invariants, directory-level contracts plus automated CI verification prevent agents and contributors from breaking local assumptions without reading entire subtrees.

## What This PR Delivers

1. **Bootstrapped EGM contracts across the repository (30 `README.md` files):**
   - **22 Peanuts contracts** covering every non-test code directory (`ghydra/` and its 6 subpackages, `scripts/`, `examples/fleet/`, `examples/mission/`, `src/main/java/eu/starsong/ghidra/` and its 10 subpackages, and `src/main/resources/ghidra_scripts/`).
   - **7 Intermediate blueprints** (`src/` hierarchy and [`examples/README.md`](../../examples/README.md) via correction policy preserving existing human documentation).
   - **1 Repository Root blueprint** in [`README.md`](../../README.md) (preserving all existing user-facing content, badges, and tool/namespace counts while adding `Local Interface & Invariants`, `Subdirectories & System Boundaries`, `Global Invariants`, `Global Side Effects`, and `System Verification`).
2. **Scope exclusion file ([`.egmignore`](../../.egmignore)):** excludes dependencies, build outputs, test suites, narrative plans, and media (`.venv/`, `venv/`, `target/`, `lib/`, `tests/`, `src/test/`, `docs/plans/`, `images/`).
3. **Automated CI verification ([`scripts/check_egm_contracts.py`](../../scripts/check_egm_contracts.py), wired into [`scripts/check_docs.py`](../../scripts/check_docs.py)):**
   - Runs automatically under `python run_tests.py --docs` and `python run_tests.py --no-ghidra` in both GitHub Actions and Gitea Actions.
   - Verifies that every non-ignored code/intermediate directory (and root `.`) has a `README.md` with the required EGM headings, balanced code fences, valid local relative Markdown links, and valid `[file:symbol]` citations against on-disk `.py`, `.java`, and `.sh` sources.
    - Also verifies the extracted root blueprint in [`docs/GHYDRA_CONTRACTS.md`](../GHYDRA_CONTRACTS.md), so the README can stay user-facing without losing citation checking.

## Design Decisions and Trade-Offs for Maintainer Review

### 1. `README.md` vs `EGM.md` (`target_filename`)

| Option | Pros | Trade-offs |
| --- | --- | --- |
| **`README.md` (used in this PR)** | Standard EGM convention; rendered automatically in GitHub/Forgejo directory views; immediately discoverable by agents and humans; existing root `README.md` and `examples/README.md` preserved via correction policy and verified by `check_docs.py` and `test_examples.py`. | Appends engineering contract sections to user-facing [`README.md`](../../README.md) and [`examples/README.md`](../../examples/README.md); root `bridge_mcp_hydra.py` interface must be summarized rather than enumerated verbatim to stay readable. |
| **`EGM.md` (`target_filename="EGM.md"`)** | Keeps root `README.md`, `examples/README.md`, and `contract/README.md` strictly user/spec-focused with zero appended contract boilerplate. | Requires passing `target_filename="EGM.md"` in future `/egm-bootstrap` and `/egm-drift-report` runs and documenting `EGM.md` explicitly in `AGENTS.md`. |

If maintainers prefer keeping `README.md` and `examples/README.md` purely human-facing, switching to `EGM.md` (either repo-wide or for roots) is mechanical before or after this PR.

### 2. Root `bridge_mcp_hydra.py` Interface Scope

[`README.md`](../../README.md) currently lists a representative subset (45 items) under `Local Interface & Invariants` plus root invariants/side effects and links [`docs/GHYDRA_TOOLS.md`](../GHYDRA_TOOLS.md) (`157 tools in 41 namespaces`). Enumerating all 300+ top-level symbols in `bridge_mcp_hydra.py` and `run_tests.py` inside the project landing page would make it unwieldy; if `bridge_mcp_hydra.py` is later split into subpackages, each new directory gets its own Peanuts contract automatically enforced by `check_egm_contracts.py`.

### 3. Structural CI Guard vs Semantic Drift Report

[`scripts/check_egm_contracts.py`](../../scripts/check_egm_contracts.py) runs deterministically in milliseconds with zero LLM or Ghidra dependencies: it catches missing contracts for new code directories, missing EGM sections, broken links, and stale `[file:symbol]` citations. Semantic drift (e.g., an invariant changed in prose without changing symbol names) is caught periodically via `/egm-drift-report` before releases or after major refactors.

### 4. Proposed `AGENTS.md` Workflow Rules (Follow-up)

Once the contract structure is agreed upon, a short follow-up edit to [`AGENTS.md`](../../AGENTS.md) (mirrored by symlinked `CLAUDE.md`) can establish:

- Read the nearest package `README.md` before modifying files in that directory.
- Update `Interface`, `Invariants`, or `Side Effects` in the same PR when public symbols, routes, CLI commands, invariants, or side effects change (`--docs` enforces structural and citation parity).
- Configure `EGM artifact directory: .dev/docs` (gitignored) for scratch `/egm-brainstorm` and `/egm-draft` outputs, committing approved specifications under `docs/designs/`.

## Phased Rollout

- **Phase 1 (This PR):** Land the 30 bootstrapped `README.md` contracts, `.egmignore`, this proposal note, and automated verification in `scripts/check_egm_contracts.py` + `scripts/check_docs.py`.
- **Phase 2 (Post-review follow-up):** Settle `README.md` vs `EGM.md` preference if needed, add `.dev/docs/` to `.gitignore`, and document the EGM contract workflow in `AGENTS.md`.
- **Phase 3 (Ongoing engineering):** Use `/egm-brainstorm` -> `/egm-draft` -> `/egm-review` for architectural changes (such as modularizing `bridge_mcp_hydra.py`) and run `/egm-drift-report` as part of release preparation.
