"""Frida dynamic instrumentation and process capture commands."""

import click

from .. import frida as frida_helper
from ..utils import rich_echo


def _section(ctx) -> dict:
    config = (ctx.obj or {}).get("config")
    return config.frida_section() if config is not None else {}


def _emit(ctx, kind: str, data) -> None:
    click.echo(ctx.obj["formatter"].format_frida({"kind": kind, "data": data}))


def _fail(ctx, exc: Exception) -> None:
    code = getattr(exc, "code", "") or ""
    prefix = f"Error [{code}]" if code else "Error"
    rich_echo(f"{prefix}: {exc}", err=True)
    ctx.exit(1)


@click.group("frida")
def frida():
    """Frida dynamic instrumentation, scenario capture, diff, and Ghidra correlation.

    Disabled by default. Enable with ``GHYDRA_FRIDA=1`` or
    ``{"frida": {"enabled": true}}`` in ``~/.ghydra/config.json``.
    """
    pass


@frida.command("status")
@click.pass_context
def frida_status_cmd(ctx):
    """Show Frida configuration and Python bindings availability."""
    cfg = frida_helper.resolve_config(_section(ctx))
    avail = frida_helper.check_frida_available()
    _emit(ctx, "status", {"config": cfg, "backend": avail})


@frida.command("processes")
@click.option("--device", default="", help="Frida device id/spec (default: local).")
@click.option("--filter", "filter_pattern", default="", help="Substring/PID filter.")
@click.pass_context
def frida_processes_cmd(ctx, device: str, filter_pattern: str):
    """List processes on a Frida device."""
    try:
        res = frida_helper.list_processes(_section(ctx), device=device, filter_pattern=filter_pattern)
        _emit(ctx, "processes", res)
    except frida_helper.FridaError as exc:
        _fail(ctx, exc)


@frida.command("modules")
@click.argument("target")
@click.option("--device", default="", help="Frida device id/spec.")
@click.option("--filter", "filter_pattern", default="", help="Module name/path substring filter.")
@click.pass_context
def frida_modules_cmd(ctx, target: str, device: str, filter_pattern: str):
    """List loaded modules and ASLR base addresses for TARGET (PID or process name)."""
    try:
        res = frida_helper.list_modules(target, _section(ctx), device=device, filter_pattern=filter_pattern)
        _emit(ctx, "modules", res)
    except frida_helper.FridaError as exc:
        _fail(ctx, exc)


@frida.command("capture")
@click.argument("target")
@click.option("--hooks", required=True, help="JSON hook array or comma-separated targets (export:foo,0x...,rva:0x...).")
@click.option("--duration", "duration_sec", type=float, default=3.0, show_default=True, help="Capture window in seconds.")
@click.option("--spawn", is_flag=True, help="Spawn TARGET before attaching.")
@click.option("--scenario", default="", help="Scenario label saved in the capture.")
@click.option("--stalker-module", default="", help="Optional module name for Stalker basic-block coverage.")
@click.option("--max-events", type=int, default=2000, show_default=True, help="Maximum captured events.")
@click.option("--capture-id", default="", help="Optional explicit capture identifier.")
@click.option("--static-base", default="", help="Static image base for RVA computation.")
@click.option("--runtime-base", default="", help="Runtime module base for RVA computation.")
@click.option("--device", default="", help="Frida device id/spec.")
@click.pass_context
def frida_capture_cmd(
    ctx,
    target: str,
    hooks: str,
    duration_sec: float,
    spawn: bool,
    scenario: str,
    stalker_module: str,
    max_events: int,
    capture_id: str,
    static_base: str,
    runtime_base: str,
    device: str,
):
    """Capture dynamic calls and optional Stalker coverage into ~/.ghydra/frida/captures/."""
    try:
        res = frida_helper.capture_scenario(
            target,
            hooks,
            duration_sec=duration_sec,
            spawn=spawn,
            scenario=scenario,
            stalker_module=stalker_module,
            max_events=max_events,
            capture_id=capture_id,
            static_image_base=static_base or None,
            runtime_module_base=runtime_base or None,
            device=device,
            settings=_section(ctx),
        )
        _emit(ctx, "capture", res)
    except frida_helper.FridaError as exc:
        _fail(ctx, exc)


@frida.command("captures")
@click.pass_context
def frida_captures_cmd(ctx):
    """List saved Frida scenario captures."""
    try:
        items = frida_helper.list_captures()
        _emit(ctx, "captures", {"captures": items, "count": len(items)})
    except frida_helper.FridaError as exc:
        _fail(ctx, exc)


@frida.command("compare")
@click.argument("capture_a")
@click.argument("capture_b")
@click.pass_context
def frida_compare_cmd(ctx, capture_a: str, capture_b: str):
    """Diff two saved Frida captures (calls, return values, args, coverage)."""
    try:
        res = frida_helper.compare_captures(capture_a, capture_b)
        _emit(ctx, "compare", res)
    except frida_helper.FridaError as exc:
        _fail(ctx, exc)


@frida.command("correlate")
@click.argument("capture_id")
@click.option("--apply-comments", is_flag=True, help="Write observed hook summaries as Ghidra function comments.")
@click.pass_context
def frida_correlate_cmd(ctx, capture_id: str, apply_comments: bool):
    """Correlate a saved capture with the active Ghidra program and optionally annotate."""
    try:
        res = frida_helper.correlate_to_ghidra(ctx.obj["client"], capture_id, apply_comments=apply_comments)
        _emit(ctx, "correlate", res)
    except frida_helper.FridaError as exc:
        _fail(ctx, exc)


@frida.command("dump-memory")
@click.argument("target")
@click.option("--address", required=True, help="Runtime hex address to dump.")
@click.option("--size", required=True, type=int, help="Byte count to read.")
@click.option("--output", "-o", default="", help="Optional destination binary path.")
@click.option("--device", default="", help="Frida device id/spec.")
@click.pass_context
def frida_dump_memory_cmd(ctx, target: str, address: str, size: int, output: str, device: str):
    """Dump live process memory bytes at ADDRESS from TARGET."""
    try:
        res = frida_helper.dump_memory(
            target, address, size, output_path=output, device=device, settings=_section(ctx)
        )
        _emit(ctx, "dump_memory", res)
    except frida_helper.FridaError as exc:
        _fail(ctx, exc)


@frida.command("script")
@click.argument("target")
@click.option("--code", required=True, help="Custom Frida JS source (requires allow_custom_script).")
@click.option("--duration", "duration_sec", type=float, default=2.0, show_default=True)
@click.option("--spawn", is_flag=True)
@click.option("--device", default="")
@click.pass_context
def frida_script_cmd(ctx, target: str, code: str, duration_sec: float, spawn: bool, device: str):
    """Run an arbitrary Frida script when allow_custom_script is opted in."""
    try:
        res = frida_helper.run_custom_script(
            target, code, duration_sec=duration_sec, spawn=spawn, device=device, settings=_section(ctx)
        )
        _emit(ctx, "script", res)
    except frida_helper.FridaError as exc:
        _fail(ctx, exc)
