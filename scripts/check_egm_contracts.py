#!/usr/bin/env python3
"""Verify Elephant-and-Goldfish Model (EGM) README contracts across the tree.

Checks every pruned non-test code directory, intermediate blueprint directory,
the repository root, and the extracted advanced root contract for:
1. Presence of a `README.md` contract file.
2. Required EGM headings (Peanuts, Intermediate Blueprint, or Root Blueprint).
3. Balanced triple-backtick code fences.
4. Valid local relative Markdown links.
5. Valid `[file:symbol]` citations against on-disk `.py`, `.java`, and `.sh` files.

Usage:
    python scripts/check_egm_contracts.py            # check, exit 0/1
    python scripts/check_egm_contracts.py --report   # print summary counts too
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: The advanced root contract moved out of README.md is still verified here.
EXTRA_CONTRACTS = ("docs/GHYDRA_CONTRACTS.md",)

DEFAULT_IGNORE_DIRS = {
    ".git", ".antigravity", ".github", ".gitea", "node_modules", "venv", ".venv",
    "env", "ENV", "dist", "build", "third_party", "__pycache__", ".pytest_cache",
    ".ruff_cache", "target", "tests", "testing", "testdata", "test",
}

CODE_EXTS = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".rs", ".go", ".zig",
    ".lean", ".f", ".f90", ".f95", ".f03", ".f08", ".hs", ".java", ".kt",
    ".scala", ".cs", ".razor", ".cshtml", ".fs", ".vb", ".py", ".rb", ".php",
    ".lua", ".sh", ".bash", ".ps1", ".psm1", ".psd1", ".r", ".R", ".ex", ".exs",
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".swift", ".m", ".dart",
    ".sql", ".proto", ".graphql", ".gql", ".thrift", ".prisma", ".tf", ".hcl", ".cue",
}

PEANUTS_HEADINGS = (
    "## Overview",
    "## Interface",
    "## Invariants",
    "## Side Effects",
    "## Verification",
)
INTERMEDIATE_HEADINGS = ("## Overview", "## Subdirectories & Boundaries")
ROOT_HEADINGS = (
    "## Local Interface & Invariants",
    "## Subdirectories & System Boundaries",
    "## Global Invariants",
    "## Global Side Effects",
    "## System Verification",
)

IGNORED_TOKENS = {
    "class", "def", "public", "static", "void", "str", "int", "bool", "dict",
    "list", "None", "True", "False", "re-exports", "constants",
}

CITE_BRACKET_RE = re.compile(r"\[([^\[\]]+\.(?:py|java|sh):[^\[\]]+)\]")
CITE_SPLIT_RE = re.compile(r"[;,]\s*(?=[A-Za-z0-9_./-]+\.(?:py|java|sh):)")
CITE_PART_RE = re.compile(r"^([A-Za-z0-9_./-]+\.(?:py|java|sh)):(.+)$")
LINK_RE = re.compile(r"\]\(([^)\s]+)\)")
LINE_RANGE_RE = re.compile(r"^L?\d+(?:-\d+)?$")


def _is_test_file(name: str) -> bool:
    stem = Path(name).stem
    return (
        stem.startswith("test_")
        or stem.endswith("_test")
        or stem.endswith("Test")
        or name.endswith(".spec.js")
        or name.endswith(".spec.ts")
    )


def _load_ignore_patterns(root: Path) -> list[tuple[str, bool]]:
    """Load ignore rules from .gitignore and .egmignore as (pattern, anchored)."""
    patterns: list[tuple[str, bool]] = []
    for filename in (".gitignore", ".egmignore"):
        path = root / filename
        if not path.exists():
            continue
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("!"):
                continue
            anchored = line.startswith("/")
            pat = line.lstrip("/").rstrip("/")
            if not pat:
                continue
            if "/" in pat:
                anchored = True
            patterns.append((pat, anchored))
    return patterns


def _is_ignored(rel: str, name: str, patterns: list[tuple[str, bool]]) -> bool:
    if name.startswith(".") or name in DEFAULT_IGNORE_DIRS:
        return True
    for pat, anchored in patterns:
        if anchored:
            if fnmatch.fnmatch(rel, pat):
                return True
        elif fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel, pat):
            return True
    return False


def discover_contract_dirs(root: Path = ROOT) -> tuple[set[str], set[str]]:
    """Return (code_dirs, intermediate_dirs) relative to root ('.' for root)."""
    patterns = _load_ignore_patterns(root)
    has_direct_code: dict[str, bool] = {}

    for dirpath, dirnames, filenames in os.walk(root):
        p = Path(dirpath)
        rel = "." if p == root else p.relative_to(root).as_posix()
        kept_children = []
        for d in sorted(dirnames):
            child_rel = d if rel == "." else f"{rel}/{d}"
            if not _is_ignored(child_rel, d, patterns):
                kept_children.append(d)
        dirnames[:] = kept_children
        non_test_code = [
            fn for fn in filenames
            if Path(fn).suffix in CODE_EXTS and not _is_test_file(fn)
        ]
        has_direct_code[rel] = bool(non_test_code)

    keep: dict[str, bool] = {}
    for rel in sorted(
        has_direct_code,
        key=lambda s: (0 if s == "." else s.count("/") + 1),
        reverse=True,
    ):
        parent_prefix = "" if rel == "." else rel
        has_kept_child = any(
            v and c != "." and (os.path.dirname(c) == parent_prefix)
            for c, v in keep.items()
        )
        keep[rel] = has_direct_code[rel] or has_kept_child

    code_dirs = {rel for rel, kept in keep.items() if kept and has_direct_code[rel]}
    intermediate_dirs = {
        rel for rel, kept in keep.items() if kept and not has_direct_code[rel]
    }
    return code_dirs, intermediate_dirs


def _check_citations(readme: Path, text: str, root: Path, problems: list[str]) -> int:
    count = 0
    src_cache: dict[Path, str] = {}
    for bracket in CITE_BRACKET_RE.findall(text):
        for part in CITE_SPLIT_RE.split(bracket):
            match = CITE_PART_RE.match(part.strip())
            if not match:
                continue
            count += 1
            fref, sym_part = match.group(1), match.group(2)
            cand_rel = readme.parent / fref
            cand_root = root / fref
            target = cand_rel if cand_rel.exists() else (cand_root if cand_root.exists() else None)
            if target is None or not target.is_file():
                problems.append(f"{readme.relative_to(root)}: missing cited file {fref}")
                continue
            if target not in src_cache:
                src_cache[target] = target.read_text(encoding="utf-8", errors="replace")
            src = src_cache[target]
            for raw_tok in re.split(r"[,/() ]+", sym_part):
                tok = raw_tok.strip()
                if not tok or LINE_RANGE_RE.match(tok):
                    continue
                leaf = tok.split(".")[-1]
                if leaf in IGNORED_TOKENS or len(leaf) < 3:
                    continue
                if leaf not in src:
                    problems.append(
                        f"{readme.relative_to(root)}: symbol '{leaf}' not found in {fref}"
                    )
    return count


def check_all(root: Path = ROOT) -> tuple[list[str], dict[str, int]]:
    """Validate all EGM contracts under root; return (problems, counts)."""
    code_dirs, intermediate_dirs = discover_contract_dirs(root)
    all_dirs = sorted(code_dirs | intermediate_dirs)
    extra_docs = [rel for rel in EXTRA_CONTRACTS if (root / rel).is_file()]
    problems: list[str] = []
    citation_count = 0

    for rel in all_dirs + extra_docs:
        if rel in extra_docs:
            readme = root / rel
        else:
            readme = root / "README.md" if rel == "." else root / rel / "README.md"
        readme_rel = readme.relative_to(root).as_posix()
        if not readme.exists():
            problems.append(f"missing EGM contract: {readme_rel}")
            continue

        text = readme.read_text(encoding="utf-8")
        if rel in extra_docs or rel == ".":
            required = ROOT_HEADINGS
        elif rel == "examples":
            required = ("## Subdirectories & Boundaries",)
        elif rel in intermediate_dirs:
            required = INTERMEDIATE_HEADINGS
        else:
            required = PEANUTS_HEADINGS

        for heading in required:
            if heading not in text:
                problems.append(f"{readme_rel}: missing required heading '{heading}'")

        fence_count = sum(1 for ln in text.splitlines() if ln.strip().startswith("```"))
        if fence_count % 2 != 0:
            problems.append(f"{readme_rel}: unbalanced triple-backtick code fences")

        for target in sorted(set(LINK_RE.findall(text))):
            if target.startswith(("http://", "https://", "#", "mailto:")):
                continue
            local = target.split("#")[0]
            if local and not (readme.parent / local).exists():
                problems.append(f"{readme_rel}: broken relative link '{target}'")

        citation_count += _check_citations(readme, text, root, problems)

    counts = {
        "contracts": len(all_dirs) + len(extra_docs),
        "peanuts": len(code_dirs - {"."}),
        "intermediate": len(intermediate_dirs),
        "citations": citation_count,
    }
    return problems, counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", action="store_true", help="print summary counts")
    args = parser.parse_args(argv)

    problems, counts = check_all(ROOT)
    if args.report:
        print(
            f"EGM contracts:    {counts['contracts']} "
            f"({counts['peanuts']} peanuts, {counts['intermediate']} intermediate, 1 root)"
        )
        print(f"EGM citations:    {counts['citations']}")

    if problems:
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        print(f"\n{len(problems)} EGM contract issue(s).", file=sys.stderr)
        return 1

    print(
        f"OK: {counts['contracts']} EGM contracts / {counts['citations']} verified citations"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
