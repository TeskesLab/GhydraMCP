"""Deep binary triage CLI commands (`ghydra triage ...`)."""

from __future__ import annotations

import click

from .. import deep_triage as deep_helper
from ..deep_triage import DeepTriageError


def _emit(ctx: click.Context, kind: str, payload: dict) -> None:
    fmt = ctx.obj["formatter"]
    click.echo(fmt.format_triage({"kind": kind, "data": payload}))


def _die(exc: DeepTriageError) -> None:
    msg = f"[{exc.code}] {exc}"
    if exc.hint:
        msg = f"{msg}\nHint: {exc.hint}"
    raise click.ClickException(msg) from exc


@click.group()
def triage() -> None:
    """Deep binary triage: LIEF layout, capa capabilities, FLOSS strings, firmware extraction."""


@triage.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Show availability of LIEF, capa, FLOSS, unblob, and binwalk."""
    _emit(ctx, "status", deep_helper.check_backends())


@triage.command()
@click.argument("binary_path", type=click.Path(exists=True, dir_okay=False))
@click.pass_context
def layout(ctx: click.Context, binary_path: str) -> None:
    """Inspect executable layout, sections, imports, and security mitigations."""
    try:
        data = deep_helper.inspect_layout(binary_path)
    except DeepTriageError as exc:
        _die(exc)
    _emit(ctx, "layout", data)


@triage.command()
@click.argument("binary_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--rules-dir", default="", help="Optional path to custom capa rules directory.")
@click.option("--timeout", "timeout_sec", type=float, default=120.0, show_default=True)
@click.option("--max-items", type=int, default=200, show_default=True)
@click.pass_context
def capa(ctx: click.Context, binary_path: str, rules_dir: str, timeout_sec: float, max_items: int) -> None:
    """Run Mandiant capa (-j) on a binary and summarize capabilities and ATT&CK tactics."""
    try:
        data = deep_helper.scan_capa(
            binary_path,
            rules_dir=rules_dir,
            timeout_sec=timeout_sec,
            max_items=max_items,
        )
    except DeepTriageError as exc:
        _die(exc)
    _emit(ctx, "capa", data)


@triage.command()
@click.argument("binary_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--min-len", type=int, default=4, show_default=True, help="Minimum string length.")
@click.option("--timeout", "timeout_sec", type=float, default=120.0, show_default=True)
@click.option("--max-strings", type=int, default=500, show_default=True)
@click.pass_context
def floss(ctx: click.Context, binary_path: str, min_len: int, timeout_sec: float, max_strings: int) -> None:
    """Run FLARE FLOSS (-j) to extract decoded, stack, tight, and static strings."""
    try:
        data = deep_helper.scan_floss(
            binary_path,
            min_len=min_len,
            timeout_sec=timeout_sec,
            max_strings=max_strings,
        )
    except DeepTriageError as exc:
        _die(exc)
    _emit(ctx, "floss", data)


@triage.command()
@click.argument("artifact_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--output-dir", default="", help="Dedicated extraction directory (auto temp dir if omitted).")
@click.option(
    "--backend",
    type=click.Choice(["auto", "unblob", "binwalk"], case_sensitive=False),
    default="auto",
    show_default=True,
)
@click.option("--max-depth", type=int, default=3, show_default=True)
@click.option("--timeout", "timeout_sec", type=float, default=180.0, show_default=True)
@click.option("--max-files", type=int, default=2000, show_default=True)
@click.pass_context
def extract(
    ctx: click.Context,
    artifact_path: str,
    output_dir: str,
    backend: str,
    max_depth: int,
    timeout_sec: float,
    max_files: int,
) -> None:
    """Safely extract firmware/containers with unblob or binwalk and list discovered executables."""
    try:
        data = deep_helper.extract_artifact(
            artifact_path,
            output_dir=output_dir,
            backend=backend.lower(),
            max_depth=max_depth,
            timeout_sec=timeout_sec,
            max_files=max_files,
        )
    except DeepTriageError as exc:
        _die(exc)
    _emit(ctx, "extract", data)
