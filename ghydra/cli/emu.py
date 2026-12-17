"""Micro-emulator sandbox commands (``ghydra emu ...``)."""

import click

from .. import emu as emu_helper
from ..utils import rich_echo


def _section(ctx) -> dict:
    config = (ctx.obj or {}).get("config")
    return config.emu_section() if config is not None else {}


def _emit(ctx, kind: str, data) -> None:
    click.echo(ctx.obj["formatter"].format_emu({"kind": kind, "data": data}))


def _fail(ctx, exc: Exception) -> None:
    code = getattr(exc, "code", "") or ""
    prefix = f"Error [{code}]" if code else "Error"
    rich_echo(f"{prefix}: {exc}", err=True)
    ctx.exit(1)


@click.group("emu")
def emu():
    """Isolated CPU micro-emulator sandbox (Unicorn) and Ghidra value tracing.

    Disabled by default. Enable with ``GHYDRA_EMU=1`` or
    ``{"emu": {"enabled": true}}`` in ``~/.ghydra/config.json``.
    """
    pass


@emu.command("status")
@click.pass_context
def emu_status_cmd(ctx):
    """Show micro-emulator configuration and installed Unicorn/Qiling/Capstone engines."""
    cfg = emu_helper.resolve_config(_section(ctx))
    avail = emu_helper.check_emu_available()
    _emit(ctx, "status", {"config": cfg, "backend": avail})


@emu.command("run")
@click.option("--code-hex", required=True, help="Machine code bytes in hex.")
@click.option("--arch", required=True, help="Target architecture (x86_64, arm64, arm_thumb, ... or Ghidra languageId).")
@click.option("--base", "base_addr", required=True, help="Base hex address to map code slice.")
@click.option("--end", "end_addr", default="", help="Optional stop hex address.")
@click.option("--regs", default="", help="Optional JSON object of initial registers.")
@click.option("--mem-writes", default="", help="Optional JSON list of {address, data_hex/text/size}.")
@click.option("--args", default="", help="Optional JSON list of function call arguments.")
@click.option("--max-steps", type=int, default=10000, show_default=True)
@click.option("--timeout", "timeout_sec", type=float, default=5.0, show_default=True)
@click.pass_context
def emu_run_cmd(ctx, code_hex, arch, base_addr, end_addr, regs, mem_writes, args, max_steps, timeout_sec):
    """Emulate a raw hex machine-code slice in an isolated Unicorn VM."""
    try:
        res = emu_helper.emulate_bytes(
            code_hex,
            arch,
            base_addr,
            end_addr=end_addr or None,
            regs=regs or None,
            mem_writes=mem_writes or None,
            args=args or None,
            max_steps=max_steps,
            timeout_sec=timeout_sec,
            settings=_section(ctx),
        )
        _emit(ctx, "run", res)
    except emu_helper.EmuError as exc:
        _fail(ctx, exc)


@emu.command("function")
@click.argument("address")
@click.option("--args", default="", help="Optional JSON list of function arguments.")
@click.option("--regs", default="", help="Optional JSON object of initial registers.")
@click.option("--mem-writes", default="", help="Optional JSON list of extra memory writes.")
@click.option("--max-bytes", type=int, default=4096, show_default=True)
@click.option("--max-steps", type=int, default=20000, show_default=True)
@click.option("--timeout", "timeout_sec", type=float, default=5.0, show_default=True)
@click.option("--apply-comment", is_flag=True, help="Write decoded strings/return value back to Ghidra.")
@click.pass_context
def emu_function_cmd(ctx, address, args, regs, mem_writes, max_bytes, max_steps, timeout_sec, apply_comment):
    """Pull bytes & arch for ADDRESS from Ghidra and emulate inside Unicorn."""
    try:
        res = emu_helper.emulate_ghidra_function(
            ctx.obj["client"],
            address,
            args=args or None,
            regs=regs or None,
            mem_writes=mem_writes or None,
            max_bytes=max_bytes,
            max_steps=max_steps,
            timeout_sec=timeout_sec,
            apply_comment=apply_comment,
            settings=_section(ctx),
        )
        _emit(ctx, "function", res)
    except emu_helper.EmuError as exc:
        _fail(ctx, exc)


@emu.command("trace-values")
@click.argument("address")
@click.option("--watch", default="", help="Comma-separated register names to watch per step.")
@click.option("--regs", default="", help="Optional JSON object of initial registers.")
@click.option("--max-bytes", type=int, default=4096, show_default=True)
@click.option("--max-steps", type=int, default=10000, show_default=True)
@click.option("--timeout", "timeout_sec", type=float, default=5.0, show_default=True)
@click.pass_context
def emu_trace_values_cmd(ctx, address, watch, regs, max_bytes, max_steps, timeout_sec):
    """Trace step-by-step register values across a Ghidra function slice."""
    try:
        watch_regs = [w.strip() for w in watch.split(",") if w.strip()] if watch else None
        res = emu_helper.trace_ghidra_values(
            ctx.obj["client"],
            address,
            watch_regs=watch_regs,
            regs=regs or None,
            max_bytes=max_bytes,
            max_steps=max_steps,
            timeout_sec=timeout_sec,
            settings=_section(ctx),
        )
        _emit(ctx, "trace_values", res)
    except emu_helper.EmuError as exc:
        _fail(ctx, exc)
