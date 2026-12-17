"""IDA Pro MCP server commands.

Drives an external ``mrexodia/ida-pro-mcp`` HTTP JSON-RPC server (IDA GUI plugin
or ``idalib-mcp`` headless worker) as an opt-in local CLI group alongside
Ghidra. Disabled by default; enable with ``GHYDRA_IDA=1`` or
``"ida": {"enabled": true}`` in ``~/.ghydra/config.json``.
"""

import json
import math
import sys
from typing import Any, Dict, Tuple

import click

from .. import ida as ida_helper
from ..client.exceptions import GhidraError
from ..utils import rich_echo

IDA_DEFAULT_TIMEOUT = 30.0


def _ida_options(func):
    """Attach common IDA endpoint selection options to a Click command."""
    func = click.option(
        "--ida-url", default="", help="Explicit ida-pro-mcp /mcp URL."
    )(func)
    func = click.option(
        "--ida-port", type=int, default=0, help="Explicit ida-pro-mcp port."
    )(func)
    func = click.option(
        "--ida-host", default="", help="IDA MCP host (default: 127.0.0.1)."
    )(func)
    return func


@click.group("ida")
def ida():
    """IDA Pro commands (via external ida-pro-mcp HTTP JSON-RPC).

    Disabled by default. Opt in via ``GHYDRA_IDA=1`` or
    ``{"ida": {"enabled": true}}`` in ``~/.ghydra/config.json``.

    \b
    Examples:
        ghydra ida instances
        ghydra ida status
        ghydra ida survey
        ghydra ida decompile main
        ghydra ida correlate --ida-addr 0x140001000
    """
    pass


def _section(ctx) -> Dict[str, Any]:
    config = (ctx.obj or {}).get("config")
    return config.ida_section() if config is not None else {}


def _emit(ctx, kind: str, data: Any) -> None:
    text = ctx.obj["formatter"].format_ida({"kind": kind, "data": data})
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        text.encode(encoding)
    except UnicodeEncodeError:
        text = text.encode(encoding, errors="replace").decode(encoding, errors="replace")
    click.echo(text)


def _attach_overflow(
    payload: Any,
    res: Dict[str, Any],
    *,
    always_truncated: bool = False,
) -> Dict[str, Any]:
    out = dict(payload) if isinstance(payload, dict) else {"value": payload}
    truncated = bool(res.get("truncated")) or bool(out.get("truncated"))
    if always_truncated or truncated:
        out["truncated"] = truncated
    if truncated and res.get("download_url"):
        out["download_url"] = res["download_url"]
    return out


def _fail(ctx, exc: Exception) -> None:
    code = getattr(exc, "code", "") or ""
    prefix = f"Error [{code}]" if code else "Error"
    rich_echo(f"{prefix}: {exc}", err=True)
    ctx.exit(1)


def _dry_run(ctx) -> bool:
    return bool((ctx.obj or {}).get("dry_run"))


def _client(
    ctx,
    *,
    host: str = "",
    port: int = 0,
    url: str = "",
    timeout: float = IDA_DEFAULT_TIMEOUT,
    md5: str = "",
    binary_path: str = "",
) -> Tuple[ida_helper.Client, Dict[str, Any]]:
    return ida_helper.resolve_client(
        _section(ctx),
        host=host or None,
        port=port or None,
        url=url or None,
        timeout=timeout,
        md5=md5,
        binary_path=binary_path,
    )


def _ghidra_program_info(ctx) -> Dict[str, Any]:
    """Fetch active Ghidra program metadata from the configured Ghidra server."""
    client = ctx.obj["client"]
    resp = client.get("program", params={})
    if not isinstance(resp, dict) or resp.get("success") is False or resp.get("error"):
        err = (resp.get("error") or resp.get("message")) if isinstance(resp, dict) else resp
        raise GhidraError(str(err or "Ghidra /program failed"))
    result = resp.get("result")
    return result if isinstance(result, dict) else resp


@ida.command("instances")
@click.pass_context
def ida_instances(ctx):
    """List discovered ida-pro-mcp GUI and idalib worker instances."""
    try:
        settings = ida_helper.resolve_config(_section(ctx))
        ida_helper.require_enabled(settings)
        instances = ida_helper.discover_instances(
            allow_remote=bool(settings.get("allow_remote")),
        )
        _emit(ctx, "instances", {"instances": instances, "count": len(instances)})
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("status")
@_ida_options
@click.pass_context
def ida_status(ctx, ida_host: str, ida_port: int, ida_url: str):
    """Show IDA Pro MCP server health and active IDB metadata."""
    try:
        client, _ = _client(ctx, host=ida_host, port=ida_port, url=ida_url)
        health = client.health(require_idle=False)
        metadata: Dict[str, Any] = {}
        if health.get("status") != "busy":
            try:
                metadata = client.metadata()
            except ida_helper.IDAError:
                metadata = {}
        _emit(ctx, "status", {
            "endpoint": client.endpoint,
            "health": health,
            "metadata": metadata,
        })
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("survey")
@_ida_options
@click.option(
    "--detail",
    type=click.Choice(["standard", "minimal"]),
    default="standard",
    show_default=True,
    help="Detail level passed to survey_binary.",
)
@click.option("--full", is_flag=True, help="Fetch overflow JSON if truncated.")
@click.pass_context
def ida_survey(ctx, detail: str, full: bool, ida_host: str, ida_port: int, ida_url: str):
    """Run IDA's single-call binary triage (survey_binary)."""
    try:
        client, _ = _client(ctx, host=ida_host, port=ida_port, url=ida_url, timeout=120.0)
        res = client.survey(detail_level=detail, fetch_full=full)
        _emit(ctx, "survey", _attach_overflow(res.get("data") or {}, res))
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("functions")
@_ida_options
@click.option("--offset", type=int, default=0, show_default=True, help="Pagination offset.")
@click.option("--count", type=int, default=100, show_default=True, help="Maximum functions.")
@click.option("--filter", "filter_pattern", default="", help="Substring/glob function filter.")
@click.option("--full", is_flag=True, help="Fetch overflow JSON if truncated.")
@click.pass_context
def ida_functions(
    ctx,
    offset: int,
    count: int,
    filter_pattern: str,
    full: bool,
    ida_host: str,
    ida_port: int,
    ida_url: str,
):
    """List functions from IDA via list_funcs."""
    try:
        client, _ = _client(ctx, host=ida_host, port=ida_port, url=ida_url)
        res = client.functions(
            offset=offset,
            count=count,
            filter_pattern=filter_pattern,
            fetch_full=full,
        )
        _emit(ctx, "functions", _attach_overflow(res.get("data") or {}, res))
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("decompile")
@click.argument("target")
@_ida_options
@click.option("--max-lines", type=int, default=500, show_default=True, help="Max output lines.")
@click.option("--offset", type=int, default=0, show_default=True, help="Starting line offset.")
@click.option("--no-addresses", is_flag=True, help="Omit inline address comments.")
@click.option("--full", is_flag=True, help="Fetch overflow JSON if truncated.")
@click.pass_context
def ida_decompile(
    ctx,
    target: str,
    max_lines: int,
    offset: int,
    no_addresses: bool,
    full: bool,
    ida_host: str,
    ida_port: int,
    ida_url: str,
):
    """Decompile TARGET (address or function name) using Hex-Rays."""
    try:
        client, _ = _client(ctx, host=ida_host, port=ida_port, url=ida_url)
        res = client.decompile(
            target,
            include_addresses=not no_addresses,
            max_lines=max_lines,
            offset=offset,
            fetch_full=full,
        )
        raw = res.get("data")
        _emit(ctx, "decompile", _attach_overflow({} if raw is None else raw, res, always_truncated=True))
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("disasm")
@click.argument("target")
@_ida_options
@click.option("--max-instructions", type=int, default=200, show_default=True, help="Max instructions.")
@click.option("--offset", type=int, default=0, show_default=True, help="Starting offset.")
@click.option("--full", is_flag=True, help="Fetch overflow JSON if truncated.")
@click.pass_context
def ida_disasm(
    ctx,
    target: str,
    max_instructions: int,
    offset: int,
    full: bool,
    ida_host: str,
    ida_port: int,
    ida_url: str,
):
    """Disassemble TARGET (address or function name) in IDA."""
    try:
        client, _ = _client(ctx, host=ida_host, port=ida_port, url=ida_url)
        res = client.disasm(
            target,
            max_instructions=max_instructions,
            offset=offset,
            fetch_full=full,
        )
        _emit(ctx, "disasm", _attach_overflow(res.get("data") or {}, res))
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("xrefs")
@click.argument("target")
@_ida_options
@click.option(
    "--direction",
    type=click.Choice(["to", "from", "both"]),
    default="both",
    show_default=True,
    help="Cross-reference direction.",
)
@click.option(
    "--xref-type",
    type=click.Choice(["any", "code", "data"]),
    default="any",
    show_default=True,
    help="Filter xref kind.",
)
@click.option("--limit", type=int, default=100, show_default=True, help="Maximum xrefs.")
@click.option("--offset", type=int, default=0, show_default=True, help="Pagination offset.")
@click.option("--full", is_flag=True, help="Fetch overflow JSON if truncated.")
@click.pass_context
def ida_xrefs(
    ctx,
    target: str,
    direction: str,
    xref_type: str,
    limit: int,
    offset: int,
    full: bool,
    ida_host: str,
    ida_port: int,
    ida_url: str,
):
    """Query IDA cross-references for TARGET (address or symbol name)."""
    try:
        client, _ = _client(ctx, host=ida_host, port=ida_port, url=ida_url)
        res = client.xrefs(
            target,
            direction=direction,
            xref_type=xref_type,
            limit=limit,
            offset=offset,
            fetch_full=full,
        )
        _emit(ctx, "xrefs", _attach_overflow(res.get("data") or {}, res))
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("strings")
@_ida_options
@click.option("--pattern", default=".*", show_default=True, help="Case-insensitive regex.")
@click.option("--limit", type=int, default=100, show_default=True, help="Maximum matches.")
@click.option("--offset", type=int, default=0, show_default=True, help="Pagination offset.")
@click.option("--full", is_flag=True, help="Fetch overflow JSON if truncated.")
@click.pass_context
def ida_strings(
    ctx,
    pattern: str,
    limit: int,
    offset: int,
    full: bool,
    ida_host: str,
    ida_port: int,
    ida_url: str,
):
    """Search strings cached in the open IDA database."""
    try:
        client, _ = _client(ctx, host=ida_host, port=ida_port, url=ida_url)
        res = client.strings(pattern=pattern, limit=limit, offset=offset, fetch_full=full)
        _emit(ctx, "strings", _attach_overflow(res.get("data") or {}, res))
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("correlate")
@_ida_options
@click.option("--ida-addr", default="", help="Translate this IDA address to Ghidra.")
@click.option("--ghidra-addr", default="", help="Translate this Ghidra address to IDA.")
@click.pass_context
def ida_correlate(
    ctx,
    ida_addr: str,
    ghidra_addr: str,
    ida_host: str,
    ida_port: int,
    ida_url: str,
):
    """Verify binary identity against Ghidra and compute RVA/imagebase delta."""
    try:
        ida_helper.require_enabled(ida_helper.resolve_config(_section(ctx)))
        ghidra_info = _ghidra_program_info(ctx)
        client, _ = _client(
            ctx,
            host=ida_host,
            port=ida_port,
            url=ida_url,
            md5=str(ghidra_info.get("md5") or ghidra_info.get("executableMD5") or ghidra_info.get("executableMd5") or ""),
            binary_path=str(ghidra_info.get("executablePath") or ghidra_info.get("path") or ghidra_info.get("name") or ""),
        )
        health = client.health(require_idle=False)
        metadata = client.metadata()
        result = ida_helper.correlate_target(ghidra_info, metadata, health)
        if ida_addr:
            result["translated_ghidra_address"] = ida_helper.ida_to_ghidra_address(
                ida_addr, result["ida_image_base"], result["ghidra_image_base"]
            )
        if ghidra_addr:
            result["translated_ida_address"] = ida_helper.ghidra_to_ida_address(
                ghidra_addr, result["ghidra_image_base"], result["ida_image_base"]
            )
        _emit(ctx, "correlate", result)
    except (ida_helper.IDAError, GhidraError) as exc:
        _fail(ctx, exc)


@ida.command("sync")
@_ida_options
@click.option(
    "--direction",
    type=click.Choice(["ghidra-to-ida", "ida-to-ghidra"]),
    default="ghidra-to-ida",
    show_default=True,
    help="Direction to propagate function names and comments.",
)
@click.option("--apply", is_flag=True, help="Apply changes (default is dry-run preview).")
@click.option("--no-comments", is_flag=True, help="Omit function comments from sync.")
@click.option("--with-signatures", is_flag=True, help="Also sync C function signatures/prototypes.")
@click.option(
    "--overwrite-named",
    is_flag=True,
    help="Overwrite non-generic target names/comments instead of recording conflicts.",
)
@click.option("--max-functions", type=int, default=1000, show_default=True, help="Max functions to compare.")
@click.pass_context
def ida_sync(
    ctx,
    direction: str,
    apply: bool,
    no_comments: bool,
    with_signatures: bool,
    overwrite_named: bool,
    max_functions: int,
    ida_host: str,
    ida_port: int,
    ida_url: str,
):
    """Diff or sync function names, comments, and signatures between Ghidra and IDA Pro."""
    try:
        ida_helper.require_enabled(ida_helper.resolve_config(_section(ctx)))
        if isinstance(max_functions, bool) or int(max_functions) <= 0:
            raise ida_helper.IDAError(
                f"Invalid max_functions {max_functions!r}; expected > 0.",
                code="IDA_ERROR",
            )
        ghidra_info = _ghidra_program_info(ctx)
        client, _ = _client(
            ctx,
            host=ida_host,
            port=ida_port,
            url=ida_url,
            md5=str(ghidra_info.get("md5") or ghidra_info.get("executableMD5") or ghidra_info.get("executableMd5") or ""),
            binary_path=str(ghidra_info.get("executablePath") or ghidra_info.get("path") or ghidra_info.get("name") or ""),
        )
        effective_apply = bool(apply and not _dry_run(ctx))
        result = ida_helper.sync_annotations(
            ctx.obj["client"],
            client,
            direction=direction,
            apply=effective_apply,
            include_comments=not no_comments,
            include_signatures=with_signatures,
            overwrite_named=overwrite_named,
            max_functions=max_functions,
        )
        _emit(ctx, "sync", result)
    except (ida_helper.IDAError, GhidraError) as exc:
        _fail(ctx, exc)


def _parse_call_arguments(arg_items, json_args: str) -> Dict[str, Any]:
    parsed: Dict[str, Any] = {}
    if json_args:
        try:
            loaded = json.loads(json_args)
        except ValueError as exc:
            raise ida_helper.IDAError(
                f"Invalid JSON passed to --json-args: {exc}",
                code="IDA_ERROR",
            ) from exc
        if not isinstance(loaded, dict):
            raise ida_helper.IDAError(
                "--json-args must decode to a JSON object.",
                code="IDA_ERROR",
            )
        parsed.update(loaded)
    for item in arg_items:
        if "=" not in item:
            raise ida_helper.IDAError(
                f"Expected KEY=VALUE for --arg, got {item!r}.",
                code="IDA_ERROR",
            )
        key, val = item.split("=", 1)
        parsed[key.strip()] = val
    return parsed


@ida.command("call")
@click.argument("tool")
@_ida_options
@click.option("--arg", "args", multiple=True, help="KEY=VALUE tool argument (repeatable).")
@click.option("--json-args", default="", help="JSON object of tool arguments.")
@click.option("--full", is_flag=True, help="Fetch overflow JSON if truncated.")
@click.option("--timeout", type=float, default=IDA_DEFAULT_TIMEOUT, show_default=True)
@click.pass_context
def ida_call(
    ctx,
    tool: str,
    args,
    json_args: str,
    full: bool,
    timeout: float,
    ida_host: str,
    ida_port: int,
    ida_url: str,
):
    """Call an ida-pro-mcp tool by name."""
    try:
        clean_tool = str(tool or "").strip()
        if not clean_tool:
            raise ida_helper.IDAError("Tool name is required.", code="IDA_ERROR")
        if isinstance(timeout, bool) or not math.isfinite(float(timeout)) or float(timeout) <= 0:
            raise ida_helper.IDAError(
                f"Invalid IDA request timeout {timeout!r}; expected a positive finite number.",
                code="IDA_ERROR",
            )
        call_args = _parse_call_arguments(args, json_args)
        if _dry_run(ctx):
            settings = ida_helper.resolve_config(_section(ctx))
            ida_helper.require_enabled(settings)
            if clean_tool in ida_helper.UNSAFE_TOOLS and not settings.get("allow_unsafe"):
                raise ida_helper.IDAError(
                    f"Refusing unsafe IDA tool {clean_tool!r}; set allow_unsafe=true (?ext=unsafe) to opt in.",
                    code="IDA_UNSAFE_REFUSED",
                )
            # Mirror resolve_client's execution precedence exactly:
            # explicit url > explicit port > explicit host > configured url >
            # configured port > discovery (no endpoint in the preview).
            preview_endpoint = None
            allow_remote = bool(settings.get("allow_remote"))
            allow_unsafe = bool(settings.get("allow_unsafe"))
            explicit_url = str(ida_url or "").strip()
            cfg_url = str(settings.get("url") or "").strip()
            eff_host = str(ida_host or settings.get("host") or ida_helper.DEFAULT_HOST)

            def _preview_url(raw: str) -> str:
                return ida_helper.validate_endpoint_url(
                    raw, allow_remote=allow_remote, allow_unsafe=allow_unsafe
                )

            def _host_url(port_num: int) -> str:
                return ida_helper.core_ida_sync.format_endpoint_url(
                    ida_helper.connectable_host(eff_host), port_num
                )

            if explicit_url:
                preview_endpoint = _preview_url(explicit_url)
            elif ida_port:
                preview_endpoint = _preview_url(_host_url(ida_helper.validate_raw_port(ida_port)))
            elif ida_host:
                eff_port = (
                    ida_helper.validate_raw_port(ida_helper.raw_port_for_validation(_section(ctx)))
                    or ida_helper.DEFAULT_PORT
                )
                preview_endpoint = _preview_url(_host_url(eff_port))
            elif cfg_url:
                preview_endpoint = _preview_url(cfg_url)
            else:
                cfg_port = ida_helper.validate_raw_port(
                    ida_helper.raw_port_for_validation(_section(ctx))
                )
                if cfg_port:
                    preview_endpoint = _preview_url(_host_url(cfg_port))
            preview_doc = {
                "dry_run": True,
                "tool": clean_tool,
                "arguments": call_args,
            }
            if preview_endpoint:
                preview_doc["endpoint"] = preview_endpoint
            _emit(ctx, "dry_run", preview_doc)
            return
        client, _ = _client(
            ctx, host=ida_host, port=ida_port, url=ida_url, timeout=timeout
        )
        res = client.call_tool(clean_tool, call_args, fetch_full=full, timeout=timeout)
        _emit(ctx, "call", res)
    except ValueError as exc:
        _fail(ctx, ida_helper.IDAError(str(exc), code="IDA_ERROR"))
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("export")
@_ida_options
@click.option("--output", "-o", default=None, help="Output directory (default: ~/.ghydra/ida/<digest>).")
@click.option("--functions", default="", help="Comma-separated function names/addresses to export.")
@click.option("--max-functions", type=int, default=500, show_default=True, help="Maximum functions to export.")
@click.option("--no-disasm", is_flag=True, help="Skip writing .asm files.")
@click.option(
    "--backend",
    type=click.Choice(["mcp", "idalib"]),
    default="mcp",
    show_default=True,
    help="Export backend: running ida-pro-mcp server or offline idalib worker.",
)
@click.option("--idb", default="", help="Binary or .i64/.idb path (for --backend idalib).")
@click.option("--force", is_flag=True, help="Re-export even if a matching cached export exists.")
@click.pass_context
def ida_export(
    ctx,
    output: str,
    functions: str,
    max_functions: int,
    no_disasm: bool,
    backend: str,
    idb: str,
    force: bool,
    ida_host: str,
    ida_port: int,
    ida_url: str,
):
    """Export IDA decompilation and disassembly into a persistent directory bundle."""
    try:
        fn_list = [part.strip() for part in str(functions or "").split(",") if part.strip()]
        client = None
        if backend == "mcp":
            client, _ = _client(ctx, host=ida_host, port=ida_port, url=ida_url, timeout=120.0)
        else:
            settings = ida_helper.resolve_config(_section(ctx))
            ida_helper.require_enabled(settings)
        res = ida_helper.export_database(
            client,
            output=output,
            functions=fn_list or None,
            max_functions=max_functions,
            include_disasm=not no_disasm,
            backend=backend,
            idb_path=idb,
            force=force,
        )
        _emit(ctx, "export", res)
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("exports")
@click.pass_context
def ida_exports(ctx):
    """List cached persistent IDA exports under ~/.ghydra/ida/."""
    try:
        exports = ida_helper.list_exports()
        _emit(ctx, "exports", {"exports": exports, "count": len(exports), "root": str(ida_helper.export_root())})
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)


@ida.command("export-read")
@click.argument("directory")
@click.argument("function", required=False, default="")
@click.option(
    "--artifact",
    type=click.Choice(["c", "asm", "index", "readme"]),
    default="c",
    show_default=True,
    help="Artifact type to read.",
)
@click.option("--max-bytes", type=int, default=40000, show_default=True, help="Maximum bytes to read.")
@click.pass_context
def ida_export_read(ctx, directory: str, function: str, artifact: str, max_bytes: int):
    """Read C, disassembly, index, or README from an IDA export directory/digest."""
    try:
        res = ida_helper.read_export(
            directory,
            function=function or None,
            artifact=artifact,
            max_bytes=max_bytes,
        )
        _emit(ctx, "export_read", res)
    except ida_helper.IDAError as exc:
        _fail(ctx, exc)
