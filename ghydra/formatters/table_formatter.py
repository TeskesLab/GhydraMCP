"""Table-based output formatter using rich library."""

import io
import json
import os
import shlex
import sys
from typing import Any, Dict

from rich import box
from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.tree import Tree

from .base import BaseFormatter


def _page_total(data: Dict[str, Any]) -> int | None:
    """How many items there are, when the answer is one page of more.

    A page that is not the whole list has to say so: "Callers (100)" reads
    as "there are 100" when there are two hundred and fifty.
    """
    meta = data.get("meta")
    if not isinstance(meta, dict):
        return None
    total = meta.get("total")
    if not isinstance(total, int) or total < 0:
        return None
    return total


def _page_note(data: Dict[str, Any], items: list) -> str:
    """The note that says the list is one page of a longer one."""
    total = _page_total(data)
    if total is None or total <= len(items):
        return ""
    return (f"There are {total} in total - this page holds {len(items)}. "
            f"Ask for the rest with --offset and --limit.")


class TableFormatter(BaseFormatter):
    """Formatter that outputs rich terminal tables and formatted text.

    Uses the rich library to create attractive terminal output with
    tables, syntax highlighting, and colors.
    """

    def __init__(self, use_colors: bool = True):
        """Initialize table formatter.

        Args:
            use_colors: Enable colored output
        """
        # Only colorize when stdout is a real terminal. The old force_terminal=use_colors
        # leaked ANSI codes into piped output, corrupting programmatic/agent parsing of hex
        # addresses. Auto-detect the TTY so default output is agent-clean without --no-color,
        # and honor the NO_COLOR convention (https://no-color.org).
        self._use_colors = use_colors and not os.environ.get("NO_COLOR") and sys.stdout.isatty()
        self.console = Console(
            color_system="auto" if self._use_colors else None,
            force_terminal=self._use_colors or None,
        )

    def _capture(self, renderable) -> str:
        """Capture rich renderable output to string.

        Args:
            renderable: Rich renderable object

        Returns:
            Captured string output
        """
        buffer = io.StringIO()
        # Mirror the main console's color decision (TTY-aware) so captured output is
        # plain when stdout is piped.
        temp_console = Console(
            file=buffer,
            color_system="auto" if self._use_colors else None,
            force_terminal=self._use_colors or None,
        )
        temp_console.print(renderable, soft_wrap=True)
        return buffer.getvalue().rstrip()

    def format_functions_list(self, data: Dict[str, Any]) -> str:
        """Format function list as table."""
        result = data.get("result", [])

        # Get total count from metadata
        metadata = data.get("metadata", {})
        total = metadata.get("size", len(result))
        offset = metadata.get("offset", 0)
        limit = metadata.get("limit", len(result))

        if not result:
            return self._capture("[yellow]No functions found[/yellow] (0 total)")

        table = Table(title=f"Functions ({total} total)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Name", style="green")
        table.add_column("Signature", style="yellow", overflow="fold")

        for fn in result:
            table.add_row(
                fn.get("address", "?"),
                fn.get("name", "?"),
                fn.get("signature", "")[:100]
            )

        # Add pagination info if showing subset
        if total > len(result):
            table.caption = f"Showing {offset + 1}-{offset + len(result)} of {total}"

        return self._capture(table)

    def format_function_info(self, data: Dict[str, Any]) -> str:
        """Format single function info."""
        result = data.get("result", {})

        if not result:
            return self._capture("[yellow]No function info available[/yellow]")

        lines = [
            f"[cyan]Address:[/cyan] {result.get('address', '?')}",
            f"[cyan]Name:[/cyan] {result.get('name', '?')}",
            f"[cyan]Signature:[/cyan] {result.get('signature', '?')}",
        ]

        if result.get("entryPoint"):
            lines.append(f"[cyan]Entry Point:[/cyan] {result['entryPoint']}")

        if result.get("thunk"):
            lines.append(f"[cyan]Thunk:[/cyan] {result['thunk']}")

        panel = Panel("\n".join(lines), title="Function Info", border_style="blue")
        return self._capture(panel)

    def _address_map_table(self, result: Dict[str, Any]) -> Table | None:
        """The map from a decompiled line to the address behind it.

        The map travels only when the caller asked for it, so an answer that
        does not carry one is rendered exactly as it was before. One row per
        entry: the map of a big function is a list of hundreds of them, and a
        blob of JSON would be worse to read than the code it belongs to.
        """
        if not isinstance(result, dict):
            return None
        entries = result.get("addressMap")
        if not isinstance(entries, list) or not entries:
            return None
        rows = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            line = entry.get("line")
            address = entry.get("address")
            if line is None or address is None:
                continue
            rows.append((str(line), str(address)))
        if not rows:
            return None
        table = Table(title=f"Addresses ({len(rows)} lines)", show_lines=False)
        table.add_column("Line", style="cyan", no_wrap=True)
        table.add_column("Address", style="green", no_wrap=True)
        for line, address in rows:
            table.add_row(escape(line), escape(address))
        return table

    def format_decompiled_code(self, data: Dict[str, Any]) -> str:
        """Format decompiled code with syntax highlighting."""
        result = data.get("result", {})
        code = (result.get("decompiled") or result.get("decompilation")
                or result.get("ccode") or result.get("decompiled_text", ""))
        retry_recommended = bool(result.get("retry_recommended"))
        suggested_timeout = result.get("suggested_timeout_seconds")
        message = result.get("message")
        decompile_error = result.get("decompile_error")

        advisory_lines = []
        if retry_recommended:
            if message:
                advisory_lines.append(f"// {message}")
            if suggested_timeout:
                advisory_lines.append(f"// Suggested timeout: {suggested_timeout}s")
            if decompile_error:
                advisory_lines.append(f"// Decompiler error: {decompile_error}")

        if advisory_lines:
            advisory_text = "\n".join(advisory_lines)
            if code:
                if advisory_text.lower() not in code.lower():
                    code = f"{code.rstrip()}\n\n{advisory_text}"
            else:
                code = advisory_text

        if not code:
            return self._capture("[red]No decompiled code available[/red]")

        code = code.strip()

        syntax = Syntax(
            code,
            "c",
            theme="monokai",
            line_numbers=True,
            word_wrap=False
        )

        # The map is asked for, not asked about: an answer without one is
        # rendered exactly as it was before.
        address_map = self._address_map_table(result)
        if address_map is None:
            return self._capture(syntax)
        return self._capture(Group(syntax, address_map))

    def format_disassembly(self, data: Dict[str, Any]) -> str:
        """Format disassembly listing."""
        result = data.get("result", {})
        instructions = result.get("instructions", [])

        if not instructions:
            return self._capture("[red]No disassembly available[/red]")

        func_info = result.get("function", {})
        title = func_info.get("name", "Disassembly")
        total = result.get("totalInstructions", len(instructions))

        lines = []
        for instr in instructions:
            addr = instr.get("address", "?")
            bytez = instr.get("bytes", "")
            mnemonic = instr.get("mnemonic", "?")
            operands = instr.get("operands", "")
            lines.append(f"{addr}  {bytez:<20s} {mnemonic:<8s} {operands}")

        disasm_text = "\n".join(lines)

        header = f"[cyan]{title}[/cyan] ({total} instructions)\n"
        return self._capture(header) + "\n" + disasm_text

    def format_memory(self, data: Dict[str, Any]) -> str:
        """Format memory as hex dump."""
        result = data.get("result", {})
        addr = result.get("address", "???")
        # Javalin server sends "hex" (continuous string); older builds sent
        # "hexBytes" (space-separated pairs).
        hex_bytes = result.get("hex") or result.get("hexBytes") or ""

        if not hex_bytes:
            return self._capture("[red]No memory data available[/red]")

        lines = [f"[cyan]Memory at 0x{addr}:[/cyan]\n"]

        if " " in hex_bytes.strip():
            byte_pairs = hex_bytes.split()
        else:
            cleaned = hex_bytes.strip()
            byte_pairs = [cleaned[i:i+2] for i in range(0, len(cleaned), 2)]

        for i in range(0, len(byte_pairs), 16):
            chunk = byte_pairs[i:i+16]

            # Address offset
            offset = f"{i:08x}"

            # Hex part - format each byte with fixed width
            hex_part = " ".join(f"{bp:>2}" for bp in chunk)

            # ASCII part
            ascii_part = ""
            for bp in chunk:
                try:
                    b = int(bp, 16)
                    ascii_part += chr(b) if 32 <= b < 127 else "."
                except:
                    ascii_part += "?"

            lines.append(f"[dim]{offset}[/dim]  {hex_part:<48}  [dim]{ascii_part}[/dim]")

        return self._capture("\n".join(lines))

    def format_xrefs(self, data: Dict[str, Any]) -> str:
        """Format cross-references as table."""
        result = data.get("result", {})
        references = result.get("references", []) if isinstance(result, dict) else result

        if not references:
            return self._capture("[yellow]No cross-references found[/yellow]")

        table = Table(title="Cross-References", show_lines=False)
        table.add_column("From", style="cyan", no_wrap=True)
        table.add_column("To", style="green", no_wrap=True)
        table.add_column("Type", style="yellow")
        table.add_column("From Function", style="dim")

        for xref in references:
            # XrefDto uses fromAddress/toAddress/fromFunction; accept legacy names.
            from_func = xref.get("fromFunction") or ""
            if not from_func and isinstance(xref.get("from_function"), dict):
                from_func = xref["from_function"].get("name", "")
            table.add_row(
                xref.get("fromAddress") or xref.get("from_addr", "?"),
                xref.get("toAddress") or xref.get("to_addr", "?"),
                xref.get("refType", "?"),
                from_func
            )

        return self._capture(table)

    def format_xrefs_by_name(self, data: Dict[str, Any]) -> str:
        """Format the references to a symbol name."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No references found[/yellow]")

        symbols = result.get("symbols") or []
        references = result.get("references") or []
        total = result.get("total", len(references))
        label = escape(str(result.get("name") or "?"))

        lines = [f"[cyan]References to '{label}'[/cyan] [dim]({len(references)} of {total})[/dim]"]

        for symbol in symbols:
            if not isinstance(symbol, dict):
                continue
            lines.append(f"  [green]{escape(str(symbol.get('name', '?')))}[/green]  "
                         f"{escape(str(symbol.get('address', '')))}  "
                         f"[dim]{escape(str(symbol.get('type', '')))}[/dim]")

        if references:
            table = Table(show_lines=False)
            table.add_column("From", style="cyan", no_wrap=True)
            table.add_column("To", style="green", no_wrap=True)
            table.add_column("Type", style="yellow")
            table.add_column("From Function", style="dim")

            for xref in references:
                if not isinstance(xref, dict):
                    continue
                from_func = xref.get("fromFunction") or ""
                if not from_func and isinstance(xref.get("from_function"), dict):
                    from_func = xref["from_function"].get("name", "")
                table.add_row(
                    escape(str(xref.get("fromAddress") or xref.get("from_addr", "?"))),
                    escape(str(xref.get("toAddress") or xref.get("to_addr", "?"))),
                    escape(str(xref.get("refType", "?"))),
                    escape(str(from_func)),
                )

            lines.append(self._capture(table))
        else:
            lines.append("  [dim](no references)[/dim]")

        return self._capture("\n".join(lines))

    def format_batch_decompile(self, data: Dict[str, Any]) -> str:
        """Format a batch decompilation."""
        items = data.get("result", [])
        if not isinstance(items, list) or not items:
            return self._capture("[yellow]No decompilation results returned[/yellow]")

        done = [i for i in items if isinstance(i, dict) and i.get("success")]
        failed = [i for i in items if isinstance(i, dict) and not i.get("success")]

        blocks = []
        for item in done:
            name = escape(str(item.get("functionName") or item.get("function_name") or "?"))
            address = escape(str(item.get("functionAddress") or item.get("function_address") or ""))
            code = (item.get("decompilation") or "").strip()
            header = f"[cyan]{name}[/cyan]  [dim]{address}[/dim]"
            if not code:
                blocks.append(header + "\n[yellow](no code)[/yellow]")
                continue
            syntax = Syntax(code, "c", theme="monokai", line_numbers=True, word_wrap=False)
            blocks.append(Group(header, syntax))

        summary = f"[cyan]Batch decompile[/cyan] [dim]({len(done)} of {len(items)} succeeded)[/dim]"
        output = self._capture(summary)
        if blocks:
            output += "\n" + self._capture(Group(*blocks))

        if failed:
            rows = []
            for item in failed:
                name = escape(str(item.get("functionName") or item.get("function_name") or "?"))
                reason = escape(str(item.get("errorMessage") or item.get("error_message") or "unknown error"))
                rows.append(f"  {name}: {reason}")
            output += "\n" + self._capture("[red]Failed:[/red]\n" + "\n".join(rows))

        return output

    def format_address_context(self, data: Dict[str, Any]) -> str:
        """Format what an address holds."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No address context returned[/yellow]")

        address = escape(str(result.get("address", "?")))
        space = escape(str(result.get("addressSpace", "?")))
        lines = [f"[cyan]Address {address}[/cyan] [dim]({space})[/dim]"]

        symbol = result.get("symbol") or {}
        if symbol:
            lines.append(f"  [green]symbol:[/green]   {escape(str(symbol.get('name', '?')))}"
                         f" [dim]({escape(str(symbol.get('type', '')))})[/dim]")

        function = result.get("function") or {}
        if function:
            lines.append(f"  [green]function:[/green] {escape(str(function.get('name', '?')))}"
                         f"  {escape(str(function.get('address', '')))}")
            signature = function.get("signature")
            if signature:
                lines.append(f"               [dim]{escape(str(signature))}[/dim]")

        instruction = result.get("instruction") or {}
        if instruction:
            lines.append(f"  [green]code:[/green]     {escape(str(instruction.get('address', '')))}"
                         f"  {escape(str(instruction.get('bytes', '')))}"
                         f"  {escape(str(instruction.get('mnemonic', '')))}"
                         f"  {escape(str(instruction.get('operands', '')))}")

        data_item = result.get("data") or {}
        if data_item:
            label = escape(str(data_item.get("label") or ""))
            lines.append(f"  [green]data:[/green]     {escape(str(data_item.get('dataType', '?')))}"
                         f"  [dim]len={escape(str(data_item.get('length', '?')))}[/dim]  {label}")

        comment = result.get("comment")
        if comment:
            lines.append(f"  [green]comment:[/green]  {escape(str(comment))}")

        eol_comment = result.get("eolComment")
        if eol_comment:
            lines.append(f"  [green]eol:[/green]      {escape(str(eol_comment))}")

        xrefs_to = result.get("xrefsTo") or []
        xrefs_from = result.get("xrefsFrom") or []

        lines.append(f"  [green]referenced by[/green] [dim]({len(xrefs_to)})[/dim]")
        for xref in xrefs_to:
            if isinstance(xref, dict):
                lines.append("    " + self._xref_line(xref))

        lines.append(f"  [green]references[/green]     [dim]({len(xrefs_from)})[/dim]")
        for xref in xrefs_from:
            if isinstance(xref, dict):
                lines.append("    " + self._xref_line(xref))

        return self._capture("\n".join(lines))

    def _xref_line(self, xref: Dict[str, Any]) -> str:
        """One cross-reference, as a line of text."""
        from_addr = escape(str(xref.get("fromAddress") or xref.get("from_addr", "?")))
        to_addr = escape(str(xref.get("toAddress") or xref.get("to_addr", "")))
        ref_type = escape(str(xref.get("refType", "?")))
        from_func = xref.get("fromFunction") or ""
        if isinstance(from_func, dict):
            from_func = from_func.get("name", "")

        line = f"{from_addr}"
        if to_addr:
            line += f" -> {to_addr}"
        line += f"  {ref_type}"
        if from_func:
            line += f"  [dim]from {escape(str(from_func))}[/dim]"
        return line

    def format_call_path(self, data: Dict[str, Any]) -> str:
        """Format a call path."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No call path returned[/yellow]")

        source = result.get("from") or {}
        target = result.get("to") or {}
        source_name = escape(str(source.get("name", "?")))
        target_name = escape(str(target.get("name", "?")))

        if not result.get("found"):
            reason = escape(str(result.get("reason") or "no path found"))
            return self._capture(f"[yellow]No call path from {source_name} to {target_name}:[/yellow] {reason}")

        path = result.get("path") or []
        lines = [f"[cyan]Call path from {source_name} to {target_name}[/cyan] "
                 f"[dim]({result.get('depth', '?')} hop(s), "
                 f"{result.get('visited', '?')} function(s) explored)[/dim]"]

        for index, fn in enumerate(path):
            if not isinstance(fn, dict):
                continue
            name = escape(str(fn.get("name", "?")))
            address = escape(str(fn.get("address", "")))
            prefix = "  " if index == 0 else "[green]->[/green] "
            lines.append(f"  {prefix}{name}  [dim]{address}[/dim]")

        return self._capture("\n".join(lines))

    def format_callers(self, data: Dict[str, Any]) -> str:
        """Format the callers of a function as a table."""
        items = data.get("result", [])
        if not isinstance(items, list) or not items:
            return self._capture("[yellow]Nobody calls it[/yellow]")

        title = f"Callers ({len(items)})"
        total = _page_total(data)
        if total is not None and total > len(items):
            title += f" of {total}"

        table = Table(title=title, show_lines=False)
        table.add_column("Name", style="green")
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Signature", style="yellow", overflow="fold")

        for item in items:
            if not isinstance(item, dict):
                continue
            table.add_row(
                escape(str(item.get("name", "?"))),
                escape(str(item.get("address", "?"))),
                escape(str(item.get("signature", ""))),
            )

        note = _page_note(data, items)
        if note:
            return self._capture(Group(table, note))

        return self._capture(table)

    def format_callees(self, data: Dict[str, Any]) -> str:
        """Format the callees of a function as a table."""
        items = data.get("result", [])
        if not isinstance(items, list) or not items:
            return self._capture("[yellow]It calls nothing[/yellow]")

        title = f"Callees ({len(items)})"
        total = _page_total(data)
        if total is not None and total > len(items):
            title += f" of {total}"

        table = Table(title=title, show_lines=False)
        table.add_column("Name", style="green")
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Signature", style="yellow", overflow="fold")

        for item in items:
            if not isinstance(item, dict):
                continue
            table.add_row(
                escape(str(item.get("name", "?"))),
                escape(str(item.get("address", "?"))),
                escape(str(item.get("signature", ""))),
            )

        note = _page_note(data, items)
        if note:
            return self._capture(Group(table, note))

        return self._capture(table)

    def format_function_analysis(self, data: Dict[str, Any]) -> str:
        """Format everything known about one function."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]Nothing to analyse[/yellow]")

        function = result.get("function") or {}
        lines = [f"[cyan]{escape(str(function.get('name', '?')))}[/cyan]  "
                 f"[dim]{escape(str(function.get('address', '')))}[/dim]"]

        signature = function.get("signature")
        if signature:
            lines.append(f"  [dim]{escape(str(signature))}[/dim]")

        code = result.get("decompilation")
        syntax = None
        if code:
            syntax = Syntax(str(code).strip(), "c", theme="monokai",
                            line_numbers=True, word_wrap=False)
        else:
            reason = result.get("decompileError")
            lines.append("")
            lines.append(f"[yellow](no decompilation{f': {escape(str(reason))}' if reason else ''})[/yellow]")

        for label, key in (("Callers", "callers"), ("Callees", "callees"), ("References", "xrefs")):
            items = result.get(key) or []
            lines.append("")
            lines.append(f"[green]{label}[/green] [dim]({len(items)})[/dim]")
            for item in items:
                if not isinstance(item, dict):
                    continue
                if key == "xrefs":
                    lines.append("    " + self._xref_line(item))
                else:
                    lines.append(f"    {escape(str(item.get('name', '?')))}"
                                 f"  [dim]{escape(str(item.get('address', '')))}[/dim]")

        # The relations are part of the answer even when the decompilation
        # worked, so the code is rendered after them and not instead of them.
        if syntax is not None:
            return self._capture(Group("\n".join(lines), syntax))

        return self._capture("\n".join(lines))

    def format_overview(self, data: Dict[str, Any]) -> str:
        """Format the overview of the loaded binary."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No overview available[/yellow]")

        program = result.get("program") or {}
        statistics = result.get("statistics") or {}

        lines = [f"[cyan]{escape(str(program.get('name', '?')))}[/cyan]"]
        if program.get("path"):
            lines.append(f"  path:     {escape(str(program['path']))}")
        lines.append(f"  language: {escape(str(program.get('language', '?')))}")
        lines.append(f"  base:     {escape(str(program.get('imageBase', '?')))}")

        counts = []
        for label, key in (("functions", "functions"), ("symbols", "symbols"),
                           ("imports", "imports"), ("blocks", "memoryBlocks")):
            value = statistics.get(key)
            if value is not None:
                counts.append(f"{value} {label}")
        if counts:
            lines.append(f"  holds:    {escape(', '.join(counts))}")

        segments = result.get("segments") or []
        if segments:
            table = Table(title=f"Segments ({len(segments)})", show_lines=False)
            table.add_column("Name", style="green", no_wrap=True)
            table.add_column("Start", style="cyan", no_wrap=True)
            table.add_column("End", style="cyan", no_wrap=True)
            table.add_column("Size", style="yellow", justify="right")

            for segment in segments:
                if not isinstance(segment, dict):
                    continue
                table.add_row(
                    escape(str(segment.get("name", "?"))),
                    escape(str(segment.get("start", "?"))),
                    escape(str(segment.get("end", "?"))),
                    escape(str(segment.get("size", "?"))),
                )
            lines.append("")
            lines.append(self._capture(table))

        imports = result.get("imports") or []
        if imports:
            lines.append("")
            lines.append(f"[green]Imports[/green] [dim]({len(imports)})[/dim]")
            for item in imports:
                if isinstance(item, dict):
                    lines.append(f"  {escape(str(item.get('name', '?')))}")

        return self._capture("\n".join(lines))

    def format_scalars(self, data: Dict[str, Any]) -> str:
        """Format scalar search results as table."""
        results = data.get("result", [])
        meta = data.get("meta", {}) or {}

        if not results:
            if meta.get("scanTruncated"):
                return self._capture("[yellow]No scalars found[/yellow] (scan truncated; "
                                     "narrow with --in-function or a more specific value)")
            return self._capture("[yellow]No scalars found[/yellow]")

        offset = meta.get("offset", 0)
        table = Table(title=f"Scalars ({offset + 1}-{offset + len(results)})", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Value", style="green", no_wrap=True)
        table.add_column("Op", style="dim", no_wrap=True)
        table.add_column("Instruction", style="yellow", overflow="fold")
        table.add_column("In Function", style="white")
        table.add_column("Calls", style="magenta")

        for s in results:
            table.add_row(
                s.get("address", "?"),
                s.get("hexValue", str(s.get("value", "?"))),
                str(s.get("operandIndex", "")),
                s.get("instruction", ""),
                s.get("inFunction") or "-",
                s.get("toFunction") or "",
            )

        output = self._capture(table)
        if meta.get("scanTruncated"):
            output += "\n" + self._capture("[yellow]Scan truncated to keep the UI responsive; "
                                           "results may be incomplete - narrow with --in-function "
                                           "or a more specific value.[/yellow]")
        return output

    def format_data_list(self, data: Dict[str, Any]) -> str:
        """Format data items list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No data items found[/yellow]")

        table = Table(title=f"Data Items ({len(result)} items)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Name", style="green")
        table.add_column("Type", style="yellow")
        table.add_column("Value", style="white", overflow="fold")

        for item in result:
            value = item.get("value", "")
            if isinstance(value, str) and len(value) > 50:
                value = value[:47] + "..."

            table.add_row(
                item.get("address", "?"),
                item.get("label") or item.get("name", ""),  # DataDto field is 'label'
                item.get("dataType", "?"),
                str(value)
            )

        return self._capture(table)

    def format_strings_list(self, data: Dict[str, Any]) -> str:
        """Format strings list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No strings found[/yellow]")

        table = Table(title=f"Strings ({len(result)} items)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Value", style="green", overflow="fold")

        for string in result:
            value = string.get("value", "")
            if len(value) > 80:
                value = value[:77] + "..."

            table.add_row(
                string.get("address", "?"),
                value
            )

        return self._capture(table)

    def format_structs_list(self, data: Dict[str, Any]) -> str:
        """Format structs list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No structs found[/yellow]")

        table = Table(title=f"Structs ({len(result)} items)", show_lines=False)
        table.add_column("Name", style="cyan")
        table.add_column("Size", style="yellow", justify="right")
        table.add_column("Fields", style="green", justify="right")

        for struct in result:
            table.add_row(
                struct.get("name", "?"),
                str(struct.get("size", 0)),
                str(struct.get("fieldCount", 0))
            )

        return self._capture(table)

    def format_struct_info(self, data: Dict[str, Any]) -> str:
        """Format struct info with fields as tree."""
        result = data.get("result", {})

        if not result:
            return self._capture("[yellow]No struct info available[/yellow]")

        tree = Tree(f"[cyan]{result.get('name', '?')}[/cyan] (size: {result.get('size', 0)})")

        fields = result.get("fields", [])
        for field in fields:
            field_str = (
                f"[green]{field.get('name', '?')}[/green] "
                f"[yellow]{field.get('type', '?')}[/yellow] "
                f"@ offset {field.get('offset', 0)}"
            )
            tree.add(field_str)

        return self._capture(tree)

    def format_project_info(self, data: Dict[str, Any]) -> str:
        """Format project info as panel."""
        result = data.get("result", {})

        if not result:
            return self._capture("[yellow]No project info available[/yellow]")

        lines = [
            f"[cyan]Name:[/cyan] {result.get('name', '?')}",
            f"[cyan]Location:[/cyan] {result.get('location', '?')}",
        ]

        if result.get("fileCount") is not None:
            lines.append(f"[cyan]File Count:[/cyan] {result['fileCount']}")

        panel = Panel("\n".join(lines), title="Project Info", border_style="blue")
        return self._capture(panel)

    def format_instances_list(self, data: Dict[str, Any]) -> str:
        """Format instances list as table."""
        instances = data.get("instances", [])

        if not instances:
            return self._capture("[yellow]No Ghidra instances found[/yellow]")

        table = Table(title=f"Ghidra Instances ({len(instances)} found)", show_lines=False)
        table.add_column("Port", style="cyan", justify="right")
        table.add_column("URL", style="blue")
        table.add_column("Project", style="green")
        table.add_column("File", style="yellow")

        for inst in instances:
            table.add_row(
                str(inst.get("port", "?")),
                inst.get("url", "?"),
                inst.get("project", "-"),
                inst.get("file", "-")
            )

        return self._capture(table)

    def format_capabilities(self, data: Dict[str, Any]) -> str:
        """Format the capability negotiation payload as a panel."""
        result = data.get("result", data)
        if not isinstance(result, dict):
            return self._capture(str(result))

        lines = [
            f"[cyan]Plugin:[/cyan] {result.get('plugin_version', '?')}",
            f"[cyan]API:[/cyan] {result.get('api_version', '?')}",
            f"[cyan]Ghidra:[/cyan] {result.get('ghidra_version', 'unknown')}",
            f"[cyan]Java:[/cyan] {result.get('java_version', 'unknown')}",
            f"[cyan]Headless:[/cyan] {result.get('headless', False)}",
        ]
        features = result.get("features") or {}
        if features:
            on = ", ".join(sorted(k for k, v in features.items() if v)) or "none"
            off = ", ".join(sorted(k for k, v in features.items() if not v)) or "none"
            lines.append(f"[cyan]Features on:[/cyan] {on}")
            lines.append(f"[cyan]Features off:[/cyan] {off}")
        limits = result.get("limits") or {}
        if limits:
            lines.append("[cyan]Limits:[/cyan] " + ", ".join(
                f"{k}={v}" for k, v in sorted(limits.items())))

        return self._capture(Panel("\n".join(lines), title="Capabilities",
                                   border_style="blue"))

    def format_context_pack(self, data: Dict[str, Any]) -> str:
        """Format a budgeted dossier as sections with a citations footer."""
        result = data.get("result", data)
        if not isinstance(result, dict):
            return self._capture(str(result))
        lines = [
            f"[cyan]Context pack[/cyan] [{result.get('template', '?')}] — "
            f"{result.get('question', '')}",
            f"program: {result.get('program') or '?'}  "
            f"budget: {result.get('budget_tokens', '?')} tokens, "
            f"used {result.get('used_tokens', '?')}",
        ]
        for section in result.get("sections") or []:
            lines.append("")
            lines.append(f"[green]## {section.get('title')}[/green]")
            # escape unconditionally: decompiled C such as buf[i] is Rich markup
            body = str(section.get("body", ""))
            lines.append(escape(body))
            if section.get("citations"):
                lines.append("  (addresses: " + ", ".join(section["citations"]) + ")")
        citations = result.get("citations") or []
        if citations:
            lines.append("")
            lines.append("[cyan]Citations:[/cyan] " + ", ".join(citations))
        omitted = result.get("omitted") or []
        if omitted:
            lines.append("[yellow]Omitted:[/yellow]")
            for item in omitted:
                lines.append(f"  - {item.get('section')}: {item.get('reason')}")
        return self._capture("\n".join(lines))

    def format_capabilities_summary(self, data: Dict[str, Any]) -> str:
        """Format a ranked capability triage as a table + evidence lines."""
        result = data.get("result", data)
        if not isinstance(result, dict):
            return self._capture(str(result))
        findings = result.get("findings") or []
        summary = result.get("summary") or {}

        table = Table(title="Capability Triage", show_lines=False)
        table.add_column("Confidence", style="yellow", justify="left")
        table.add_column("ID", style="cyan")
        table.add_column("Technique", style="green")
        table.add_column("Score", style="magenta", justify="right")
        table.add_column("Evidence", style="white")

        for finding in findings:
            evidence = ", ".join(
                f"{item.get('kind')}:{item.get('name')}"
                for item in (finding.get("evidence") or [])[:2]) or "-"
            table.add_row(
                str(finding.get("confidence", "?")),
                str(finding.get("id", "?")),
                str(finding.get("name", "?")),
                str(finding.get("score", 0)),
                evidence,
            )

        footer = (
            f"Scanned {summary.get('imports_scanned', 0)} imports / "
            f"{summary.get('strings_scanned', 0)} strings against "
            f"{summary.get('rules', 0)} rules. "
            + str(result.get("method", ""))
        )
        if not findings:
            footer += "  No known technique patterns matched."
        rendered = self._capture(table)
        return rendered + "\n" + footer

    def format_simple_result(self, data: Dict[str, Any]) -> str:
        """Format simple success/info response."""
        result = data.get("result", {})

        if isinstance(result, str):
            return self._capture(f"[green]{result}[/green]")

        if isinstance(result, dict) and "message" in result:
            return self._capture(f"[green]{result['message']}[/green]")

        if isinstance(result, list):
            if not result:
                return self._capture("[green]Success[/green] (no items)")
            rows = []
            for item in result:
                if isinstance(item, dict):
                    rows.append(", ".join(f"{k}: {v}" for k, v in item.items() if k != "_links"))
                else:
                    rows.append(str(item))
            return self._capture("\n".join(rows))

        lines = []
        for key, value in result.items():
            if key not in ("_links",):
                lines.append(f"[cyan]{key}:[/cyan] {value}")

        if lines:
            return self._capture("\n".join(lines))

        return self._capture("[green]Success[/green]")

    def format_classes_list(self, data: Dict[str, Any]) -> str:
        """Format classes list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No classes found[/yellow]")

        table = Table(title=f"Classes ({len(result)} items)", show_lines=False)
        table.add_column("Name", style="cyan")
        table.add_column("Namespace", style="dim")

        for item in result:
            table.add_row(
                item.get("simpleName", item.get("name", "?")),
                item.get("namespace", "")
            )

        return self._capture(table)

    def format_symbols_list(self, data: Dict[str, Any]) -> str:
        """Format symbols list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No symbols found[/yellow]")

        table = Table(title=f"Symbols ({len(result)} items)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Type", style="yellow")
        table.add_column("Name", style="green")

        for item in result:
            primary = " *" if item.get("isPrimary") else ""
            table.add_row(
                item.get("address", "?"),
                item.get("type", "?"),
                item.get("name", "?") + primary
            )

        return self._capture(table)

    def format_segments_list(self, data: Dict[str, Any]) -> str:
        """Format segments list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No segments found[/yellow]")

        table = Table(title=f"Segments ({len(result)} items)", show_lines=False)
        table.add_column("Name", style="cyan")
        table.add_column("Start", style="green", no_wrap=True)
        table.add_column("End", style="green", no_wrap=True)
        table.add_column("Size", style="yellow", justify="right")
        table.add_column("Perms", style="white")
        table.add_column("Init", style="dim")

        for seg in result:
            # MemoryBlockDto serializes isRead/isWrite/isExecute/isInitialized.
            perms = ""
            perms += "R" if seg.get("isRead", seg.get("readable")) else "-"
            perms += "W" if seg.get("isWrite", seg.get("writable")) else "-"
            perms += "X" if seg.get("isExecute", seg.get("executable")) else "-"
            init = "init" if seg.get("isInitialized", seg.get("initialized")) else "uninit"
            table.add_row(
                seg.get("name", "?"),
                seg.get("start", "?"),
                seg.get("end", "?"),
                str(seg.get("size", 0)),
                perms,
                init
            )

        return self._capture(table)

    def format_namespaces_list(self, data: Dict[str, Any]) -> str:
        """Format namespaces list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No namespaces found[/yellow]")

        table = Table(title=f"Namespaces ({len(result)} items)", show_lines=False)
        table.add_column("Name", style="cyan")

        for item in result:
            name = item if isinstance(item, str) else item.get("name", "?")
            table.add_row(name)

        return self._capture(table)

    def format_variables_list(self, data: Dict[str, Any]) -> str:
        """Format variables list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No variables found[/yellow]")

        table = Table(title=f"Variables ({len(result)} items)", show_lines=False)
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Scope", style="yellow")
        table.add_column("Type", style="green")
        table.add_column("Name", style="white")
        table.add_column("Function", style="dim")

        for v in result:
            table.add_row(
                v.get("address", "?"),
                v.get("type", "?"),
                v.get("dataType", "?"),
                v.get("name", "?"),
                v.get("function", "")
            )

        return self._capture(table)

    def format_datatypes_list(self, data: Dict[str, Any]) -> str:
        """Format datatypes list as table."""
        result = data.get("result", [])

        if not result:
            return self._capture("[yellow]No data types found[/yellow]")

        table = Table(title=f"Data Types ({len(result)} items)", show_lines=False)
        table.add_column("Kind", style="yellow")
        table.add_column("Name", style="cyan")
        table.add_column("Size", style="green", justify="right")
        table.add_column("Category", style="dim")

        for dt in result:
            table.add_row(
                dt.get("kind", "?"),
                dt.get("name", "?"),
                str(dt.get("length", 0)),
                dt.get("category", "/")
            )

        return self._capture(table)

    def format_callgraph(self, data: Dict[str, Any]) -> str:
        """Format analysis callgraph as a readable tree with summary.

        Server shape: {root: {name, address, ...}, depth, direction,
                       callers: [{function: {...}, callers: [...]}],
                       callees: [{function: {...}, callees: [...]}]}
        """
        result = data.get("result", {})
        if not isinstance(result, dict) or not isinstance(result.get("root"), dict):
            return self._capture("[yellow]No call graph data available[/yellow]")

        root = result["root"]
        root_name = root.get("name", "?")
        root_addr = root.get("address", "")
        depth = result.get("depth")

        summary = self._capture(
            f"[cyan]Call Graph[/cyan] for {root_name} ({root_addr})"
            + (f" depth={depth}" if depth is not None else "")
        )

        def build_tree(title: str, nodes, child_key: str) -> str:
            tree = Tree(f"[cyan]{title}[/cyan]")

            def add_nodes(parent, items, level=0, budget=None):
                if budget is None:
                    budget = [200]
                if not isinstance(items, list):
                    return
                for node in items:
                    if budget[0] <= 0:
                        parent.add("[dim]...[/dim]")
                        return
                    if not isinstance(node, dict):
                        continue
                    fn = node.get("function", {})
                    label = f"{fn.get('name', '?')} ({fn.get('address', '?')})"
                    child = parent.add(f"[green]{label}[/green]")
                    budget[0] -= 1
                    add_nodes(child, node.get(child_key), level + 1, budget)

            add_nodes(tree, nodes)
            return self._capture(tree)

        parts = [summary]
        callers = result.get("callers")
        if callers is not None:
            parts.append(build_tree(f"Callers ({len(callers)})", callers, "callers")
                         if callers else self._capture("[yellow]No callers[/yellow]"))
        callees = result.get("callees")
        if callees is not None:
            parts.append(build_tree(f"Callees ({len(callees)})", callees, "callees")
                         if callees else self._capture("[yellow]No callees[/yellow]"))

        return "\n".join(parts)

    def format_dataflow(self, data: Dict[str, Any]) -> str:
        """Format analysis dataflow output."""
        result = data.get("result", {})
        if not isinstance(result, dict):
            return self._capture("[yellow]No data flow data available[/yellow]")

        steps = result.get("steps", [])
        if not isinstance(steps, list):
            steps = []

        table = Table(title="Data Flow", show_lines=False)
        table.add_column("Step", style="cyan", justify="right")
        table.add_column("Address", style="green", no_wrap=True)
        table.add_column("Instruction", style="white", overflow="fold")
        table.add_column("Function", style="dim")
        table.add_column("Refs", style="yellow", justify="right")

        for i, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                continue
            # Server steps carry instruction text + containing function + references.
            table.add_row(
                str(i),
                str(step.get("address", step.get("to", step.get("from", "?")))),
                str(step.get("instruction", step.get("description", step.get("label", "")))),
                str(step.get("function", "")),
                str(step.get("reference_count", len(step.get("references", []))))
            )

        header = []
        for key in ("start_address", "address", "direction", "max_steps", "truncated"):
            if key in result:
                header.append(f"[cyan]{key}:[/cyan] {result.get(key)}")

        if not table.rows:
            return self._capture("\n".join(header) if header else "[yellow]No data flow steps found[/yellow]")

        header_text = self._capture("\n".join(header)) if header else ""
        body = self._capture(table)
        return f"{header_text}\n{body}".strip()

    def format_x64dbg(self, data: Dict[str, Any]) -> str:
        """Format an x64dbg MCP server result.

        Args:
            data: Result with 'kind' (what was requested) and 'data' (the
                  payload returned by the x64dbg plugin)

        Returns:
            Formatted string output
        """
        kind = data.get("kind", "")
        payload = data.get("data", {})
        if not isinstance(payload, dict):
            payload = {}

        if kind == "status":
            lines = [
                f"[cyan]x64dbg MCP server:[/cyan] reachable at "
                f"{escape(str(payload.get('host')))}:{payload.get('port')}",
                f"[cyan]Tools:[/cyan] {payload.get('tools', 0)}",
            ]
            modules = payload.get("modules") or []
            if modules:
                lines.append(f"[cyan]Modules ({len(modules)}):[/cyan]")
                for module in modules:
                    lines.append(
                        f"  {hex(module.get('base', 0))}  {hex(module.get('size', 0))}  "
                        f"{escape(str(module.get('path')))}"
                    )
            else:
                lines.append("[cyan]Modules:[/cyan] none loaded (no debug session?)")
            if payload.get("debug_state"):
                lines.append(f"[cyan]State:[/cyan] {escape(str(payload['debug_state']))}")
            return self._capture("\n".join(lines))

        if kind == "tools":
            tools = payload.get("tools") or []
            lines = [f"[cyan]x64dbg tools ({payload.get('count', len(tools))}):[/cyan]", ""]
            for tool in tools:
                description = str(tool.get("description") or "").split("\n")[0]
                if len(description) > 110:
                    description = description[:107] + "..."
                lines.append(f"  [cyan]{escape(str(tool.get('name')))}[/cyan]")
                if description:
                    lines.append(f"    {escape(description)}")
            lines.append("")
            lines.append("Call one with: ghydra x64dbg call <name> --arg value")
            return self._capture("\n".join(lines))

        if kind == "dry_run":
            # A preview is not a result: nothing was sent, and the answer has to
            # say so before it says what would have been.
            lines = ["[yellow]dry run: nothing was sent to the debugger[/yellow]"]
            tool = payload.get("tool")
            if tool:
                lines.append(f"  Would call: {escape(str(tool))}")
                arguments = payload.get("arguments")
                if arguments:
                    lines.append(f"  Arguments: {escape(json.dumps(arguments))}")
            for key in ("runtime_address", "static_address", "binary"):
                if payload.get(key):
                    lines.append(f"  {key.replace('_', ' ').capitalize()}: "
                                 f"{escape(str(payload[key]))}")
            return self._capture("\n".join(lines))

        if kind == "call":
            # The plugin's own text carries a "[state]" marker, and Rich reads
            # a bracketed word as a style: without the escape the marker is
            # swallowed and the agent loses the line it needs.
            return self._capture(
                f"[cyan]{escape(str(payload.get('tool')))}[/cyan]\n\n"
                f"{escape(str(payload.get('text', '')))}"
            )

        if kind == "target":
            return self._capture("\n".join([
                "[cyan]Ghidra and x64dbg agree on this binary:[/cyan]",
                f"  Binary:      {escape(str(payload.get('binary')))}",
                f"  Image base:  {hex(payload.get('image_base') or 0)}  (Ghidra, in the file)",
                f"  Module base: {hex(payload.get('module_base') or 0)}  (x64dbg, in the process)",
                f"  Delta:       {hex(payload.get('delta') or 0)}",
                "",
                "runtime = static - image_base + module_base",
            ]))

        if kind in ("breakpoint_at", "go_to"):
            lines = [
                f"[cyan]{'Breakpoint set at' if kind == 'breakpoint_at' else 'Runtime address'}[/cyan] "
                f"{escape(str(payload.get('runtime_address')))} "
                f"(static {escape(str(payload.get('static_address')))})",
                f"  Binary: {escape(str(payload.get('binary')))}",
            ]
            if payload.get("image_base"):
                lines.append(f"  Image base:  {payload.get('image_base')}")
                lines.append(f"  Module base: {payload.get('module_base')}")
            text = payload.get("text")
            if text:
                lines.append("")
                # The plugin's own text, escaped for the same reason as above.
                lines.append(escape(str(text)))
            return self._capture("\n".join(lines))

        return self._capture(str(payload))

    def format_kuna(self, data: Dict[str, Any]) -> str:
        """Format a Kuna decompiler result.

        Args:
            data: Result with 'kind' (what was requested) and 'data' (the
                  payload returned by Kuna)

        Returns:
            Formatted string output
        """
        kind = data.get("kind", "")
        payload = data.get("data", {})
        if not isinstance(payload, dict):
            payload = {}

        if kind == "status":
            state = "enabled" if payload.get("enabled") else "disabled"
            # The version and the path come from the outside world: square
            # brackets are rich markup, and rich eats "[kuna 1.988]" whole if
            # the whole group is not escaped.
            lines = [
                f"[cyan]Kuna integration:[/cyan] {state} "
                f"(opt-in via {payload.get('source', 'unknown')})",
                f"[cyan]Binary:[/cyan] {escape(str(payload.get('binary') or 'not found'))}"
                + (f"  {escape('[' + str(payload.get('version')) + ']')}"
                   if payload.get("version") else ""),
                f"[cyan]Config:[/cyan] {escape(str(payload.get('config_file', '')))}",
                f"[cyan]Work:[/cyan] {escape(str(payload.get('work_dir', '')))}",
            ]
            exports = payload.get("exports") or []
            if exports:
                lines.append("")
                lines.append(f"[cyan]Exports on disk ({len(exports)}):[/cyan]")
                for export in exports:
                    streaming = "  (streaming)" if export.get("streaming") else ""
                    lines.append(
                        f"  {export.get('digest')}  "
                        f"{export.get('functions', 0)} functions  "
                        f"{escape(str(export.get('binary') or 'unknown binary'))}{streaming}"
                    )
                    lines.append(
                        f"    kuna://export/{export.get('digest')}/index.jsonl"
                    )
            return self._capture("\n".join(lines))

        if kind == "summary":
            summary = payload.get("summary", {}) or {}
            entry = summary.get("entry") or {}
            main = summary.get("main") or {}
            lines = [
                f"[cyan]Binary:[/cyan] {payload.get('binary', '?')}",
                f"[cyan]Functions:[/cyan] {payload.get('count', '?')} "
                f"(total {payload.get('total', '?')})",
            ]
            if entry:
                lines.append(
                    f"[cyan]Entry:[/cyan] {entry.get('name')} @ {entry.get('address_hex')}"
                )
            if main:
                lines.append(
                    f"[cyan]Main:[/cyan] {main.get('name')} @ {main.get('address_hex')}"
                )
            lines.append(
                f"[cyan]Reachable:[/cyan] {summary.get('reachable_from_entry', '?')} from entry"
            )
            lines.append(f"[cyan]No callers:[/cyan] {summary.get('no_callers', '?')}")
            lines.append(f"[cyan]Code bytes:[/cyan] {summary.get('code_bytes', '?')}")

            buckets = summary.get("size_buckets") or []
            if buckets:
                lines.append("")
                lines.append("[cyan]Size buckets:[/cyan]")
                for bucket in buckets:
                    lines.append(
                        f"  {str(bucket.get('bucket', '?')):>10}  {bucket.get('count', 0)}"
                    )

            largest = summary.get("largest") or []
            if largest:
                lines.append("")
                lines.append("[cyan]Largest functions:[/cyan]")
                for fn in largest[:10]:
                    lines.append(
                        f"  {fn.get('name', '?'):<28} {fn.get('size', 0):>7} bytes"
                        f"  @ {fn.get('address_hex', '?')}"
                    )

            return self._capture("\n".join(lines))

        if kind == "functions":
            functions = payload.get("functions", []) or []
            total = payload.get("total", len(functions))
            offset = payload.get("offset", 0)
            if not functions:
                return self._capture("[yellow]No functions found[/yellow]")

            table = Table(title=f"Functions ({total} total)", show_lines=False, box=box.ASCII)
            table.add_column("Address", style="cyan", no_wrap=True)
            table.add_column("Name", style="green")
            table.add_column("Size", style="yellow", justify="right")

            for fn in functions:
                table.add_row(
                    str(fn.get("address_hex", "?")),
                    escape(str(fn.get("name", "?"))),
                    str(fn.get("size", 0)),
                )

            if total > len(functions):
                table.caption = f"Showing {offset + 1}-{offset + len(functions)} of {total}"

            return self._capture(table)

        if kind == "decompile":
            functions = payload.get("functions") or []
            if not functions:
                return self._capture("[yellow]No decompiled function available[/yellow]")
            fn = functions[0]
            code = (fn.get("code") or "").strip()
            header = (
                f"{fn.get('name', '?')} @ {fn.get('address_hex', '?')} "
                f"({fn.get('size', 0)} bytes)"
            )
            if not code:
                return self._capture(f"{header}\n\n[yellow]No code returned[/yellow]")
            syntax = Syntax(code, "c", theme="monokai", line_numbers=True, word_wrap=False)
            return f"{self._capture(header)}\n{self._capture(syntax)}"

        if kind == "disassemble":
            target = payload.get("target") or {}
            instructions = payload.get("instructions", []) or []
            if not instructions:
                return self._capture("[yellow]No instructions returned[/yellow]")

            table = Table(
                title=(
                    f"Disassembly of {target.get('name', '?')} "
                    f"({payload.get('start_hex', '?')}-{payload.get('end_hex', '?')})"
                ),
                show_lines=False,
                box=box.ASCII,
            )
            table.add_column("Address", style="cyan", no_wrap=True)
            table.add_column("Bytes", style="dim", no_wrap=True)
            table.add_column("Instruction", style="white")

            for instruction in instructions:
                table.add_row(
                    str(instruction.get("address_hex", "?")),
                    str(instruction.get("bytes", "")),
                    escape(str(instruction.get("text", ""))),
                )

            return self._capture(table)

        if kind == "read":
            rows = payload.get("rows", []) or []
            if not rows:
                return self._capture("[yellow]No bytes returned[/yellow]")
            lines = [
                f"[cyan]Bytes at[/cyan] {payload.get('start_hex', '?')} "
                f"({payload.get('bytes', 0)} bytes)",
                "",
            ]
            for row in rows:
                lines.append(
                    f"  {str(row.get('address_hex', '?')):<18} "
                    f"{str(row.get('bytes', '')):<34} {row.get('ascii', '')}"
                )
            return self._capture("\n".join(lines))

        if kind == "strings":
            strings = payload.get("strings", []) or []
            total = payload.get("count", len(strings))
            if not strings:
                return self._capture("[yellow]No strings matched[/yellow]")

            table = Table(title=f"Strings matching /{payload.get('filter', '')}/",
                          show_lines=False, box=box.ASCII)
            table.add_column("Address", style="cyan", no_wrap=True)
            table.add_column("Text", style="white", overflow="fold")
            table.add_column("Section", style="dim")
            table.add_column("Xrefs", style="yellow", justify="right")

            for entry in strings:
                table.add_row(
                    str(entry.get("address_hex", "?")),
                    escape(str(entry.get("text", "")).replace("\n", "\\n")),
                    str(entry.get("section", "?")),
                    str(entry.get("xrefs_count", 0)),
                )

            if total > len(strings):
                table.caption = f"Showing {len(strings)} of {total}"

            return self._capture(table)

        if kind == "crypto":
            constants = payload.get("constants", []) or []
            if not constants:
                return self._capture("[yellow]No crypto constants found[/yellow]")

            table = Table(title=f"Crypto constants ({len(constants)})",
                          show_lines=False, box=box.ASCII)
            table.add_column("Algorithm", style="cyan", no_wrap=True)
            table.add_column("Name", style="white", overflow="fold")
            table.add_column("Address", style="green", no_wrap=True)
            table.add_column("Section", style="dim")

            for entry in constants:
                table.add_row(
                    str(entry.get("algorithm", "?")),
                    escape(str(entry.get("name", ""))),
                    str(entry.get("address_hex", "?")),
                    str(entry.get("section", "?")),
                )

            return self._capture(table)

        if kind == "xrefs":
            target = payload.get("target") or {}
            xrefs = payload.get("xrefs", []) or []
            if not xrefs:
                return self._capture("[yellow]No cross-references found[/yellow]")

            table = Table(
                title=(
                    f"Cross-references {payload.get('direction', '?')} "
                    f"{target.get('name', '?')} ({len(xrefs)})"
                ),
                show_lines=False,
                box=box.ASCII,
            )
            table.add_column("Address", style="cyan", no_wrap=True)
            table.add_column("Kind", style="yellow", no_wrap=True)
            table.add_column("Instruction", style="white")

            for xref in xrefs:
                table.add_row(
                    str(xref.get("address_hex", "?")),
                    str(xref.get("kind", "?")),
                    escape(str(xref.get("instruction", ""))),
                )

            return self._capture(table)

        if kind == "unpack":
            output = payload.get("output", payload.get("unpacked", payload.get("path", "?")))
            return self._capture(
                f"[cyan]Unpacked[/cyan] {payload.get('binary', '?')}\n"
                f"[cyan]Output:[/cyan] {output}"
            )

        if kind == "export":
            reused = payload.get("reused")
            lines = [
                f"[cyan]{'Reused' if reused else 'Exported'}[/cyan] "
                f"{escape(str(payload.get('binary', '?')))}",
                f"[cyan]Dir:[/cyan] {escape(str(payload.get('dir', '?')))}",
                f"[cyan]Functions:[/cyan] {payload.get('functions', 0)} "
                f"({payload.get('failed', 0)} failed)",
            ]
            if reused:
                lines.append(
                    "[cyan]The export was already there:[/cyan] the binary was not analysed again"
                )
            for failure in payload.get("failures", []) or []:
                lines.append(
                    f"  [red]ERROR[/red] {failure.get('name', '?')}: {failure.get('error')}"
                )
            return self._capture("\n".join(lines))

        if kind == "export-read":
            functions = payload.get("functions")
            if functions is not None:
                table = Table(title=f"Exported functions ({payload.get('total', len(functions))})",
                              show_lines=False, box=box.ASCII)
                table.add_column("Address", style="cyan", no_wrap=True)
                table.add_column("Name", style="green")
                table.add_column("Size", style="yellow", justify="right")

                for record in functions:
                    table.add_row(
                        str(record.get("addr", "?")),
                        escape(str(record.get("name", "?"))),
                        str(record.get("size", 0)),
                    )

                return self._capture(table)

            header = f"{payload.get('artifact', '?')} for {payload.get('function') or 'export'}"
            return self._capture(f"{header}\n\n{payload.get('text', '')}")

        return self._capture(str(payload))

    def format_error(self, error: Exception) -> str:
        """Format error message."""
        from ..client.exceptions import GhidraAPIError

        if isinstance(error, GhidraAPIError):
            return f"[red]Error [{error.code}]:[/red] {error.message}"

        return f"[red]Error:[/red] {str(error)}"

    def format_connections(self, data: Dict[str, Any]) -> str:
        """Show usable profile IDs and grants, never credential store entries."""
        table = Table(title="Worker connection profiles", box=box.ROUNDED)
        for heading in ("Profile", "Kind", "Backend", "Permissions"):
            table.add_column(heading)
        for row in data.get("result", []):
            table.add_row(*(escape(str(row.get(key, ""))) for key in ("id", "kind", "backend")),
                          escape(", ".join(row.get("permissions", []))))
        return self._capture(table)

    def format_repository(self, data: Dict[str, Any]) -> str:
        """Keep native versions, checkout state and truncation visible."""
        result = data.get("result", {})
        return self._capture(Syntax(json.dumps(result, ensure_ascii=False, indent=2),
                                    "json", background_color="default", word_wrap=True))

    def _format_bsim_multi(self, data: Dict[str, Any]) -> str:
        result = data.get("result", data)
        overview = result.get("mode") == "overview"
        lines = [f"BSim {result.get('mode')}: {result.get('program')}",
                 f"  source program ID: {result.get('source_program_id')}",
                 f"  source modification: {result.get('source_modification')}",
                 f"  scope: {'address-ordered page; ranking is page-local, not global' if overview else 'explicit source entries only'}",
                 f"  scanned: {result.get('scanned', 0)}; searched: {result.get('searched', 0)}",
                 f"  thresholds: similarity >= {result.get('min_similarity')}, significance >= {result.get('min_significance')}",
                 f"  candidate limit: {result.get('max_matches')} per source",
                 "  filters (AND, exact metadata): "
                 + json.dumps(result.get("filters", {}), ensure_ascii=False, sort_keys=True),
                 "  available categories: "
                 + json.dumps(result.get("available_categories", []), ensure_ascii=False)]
        for row in result.get("results", []):
            lines.append(f"  {row.get('source_address')} {row.get('function')}: {row.get('status')}")
            for match in row.get("matches", []):
                lines.append(f"    {match.get('similarity')} similarity, significance {match.get('significance')}: "
                             f"{match.get('function')} @ {match.get('address')} in {match.get('executable')}")
                lines.append(f"      match_id: {match.get('match_id')}"
                             + ("" if match.get("reference_available") else " (reference unavailable)"))
            if row.get("code") or row.get("reason"):
                lines.append(f"    {row.get('code') or ''}: {row.get('reason') or ''}")
            if row.get("complete") is not True:
                lines.append("    incomplete: skipped/failed search, missing signature or bounded candidates; not whole-corpus absence")
        lines.append("  complete: " + ("yes" if result.get("complete") is True else
                     "no — more pages, skipped/failed sources or bounded candidates remain"))
        if overview:
            lines.append(f"  page offset: {result.get('offset')}; max functions: {result.get('max_functions')}; "
                         f"next offset: {result.get('next_offset')}; has more: {result.get('has_more')}")
            if result.get("has_more"):
                command = data.get("_next_command") or (
                    f"ghydra bsim overview --offset {result.get('next_offset')} "
                    f"--max-functions {result.get('max_functions')} --max-matches {result.get('max_matches')} "
                    f"--expected-program {shlex.quote(result.get('source_program_id', ''))} "
                    f"--expected-modification {result.get('source_modification')}")
                lines.append(f"Next: {command}")
                lines.append("  Retain the same instance, profile, thresholds and exact filters.")
        if result.get("reason"):
            lines.append(f"  {result['reason']}")
        return "\n".join(lines)

    def format_bsim_overview(self, data: Dict[str, Any]) -> str:
        """Show page-local ranking and actionable stamped continuation."""
        return self._format_bsim_multi(data)

    def format_bsim_batch_query(self, data: Dict[str, Any]) -> str:
        """Show every selected source, candidate ID and incomplete/error reason."""
        return self._format_bsim_multi(data)

    def format_bsim_comparison(self, data: Dict[str, Any]) -> str:
        """Show code/signature/type differences without hiding incomplete evidence."""
        from ..core.bsim_compare import render_comparison
        return render_comparison(data.get("result", {}))

    def format_bsim_prepare_apply(self, data: Dict[str, Any]) -> str:
        """Keep every native proposal and the explicit apply token visible."""
        heading = ("Dry run: no changes applied." if data.get("dry_run") else
                   "No changes applied. Review preview, then use bsim apply-match explicitly.")
        return heading + "\n" + json.dumps(data.get("result", {}), ensure_ascii=False, indent=2)

    def format_bsim_apply_match(self, data: Dict[str, Any]) -> str:
        """Report application only when the native result explicitly confirms it."""
        result = data.get("result", {})
        heading = ("Applied prepared signature and types." if
                   isinstance(result, dict) and result.get("applied") is True else
                   "No application confirmed.")
        return heading + "\n" + json.dumps(result, ensure_ascii=False, indent=2)

    def format_search_results(self, data: Dict[str, Any]) -> str:
        """Show the unified search hits, grouped by kind."""
        result = data.get("result", {}) or {}
        hits = result.get("hits", []) or []
        counts = result.get("counts", {}) or {}

        summary = (f"[cyan]Search:[/cyan] {escape(str(result.get('query', '')))}  "
                   f"[dim]{result.get('count', len(hits))} hit(s)[/dim]")
        if counts:
            breakdown = ", ".join(
                f"{escape(str(kind))}: {count}" for kind, count in counts.items())
            summary += f"  [dim]({breakdown})[/dim]"

        if not hits:
            return self._capture(summary + "\n[yellow]Nothing matched[/yellow]")

        table = Table(show_lines=False)
        table.add_column("Kind", style="yellow", no_wrap=True)
        table.add_column("Name", style="green", overflow="fold")
        table.add_column("Address", style="cyan", no_wrap=True)
        table.add_column("Snippet", style="white", overflow="fold")
        table.add_column("Score", style="dim", justify="right", no_wrap=True)

        for hit in hits:
            table.add_row(
                escape(str(hit.get("kind", "?"))),
                escape(str(hit.get("name", ""))),
                escape(str(hit.get("address", ""))),
                escape(str(hit.get("snippet", ""))),
                str(hit.get("score", "")),
            )

        return self._capture(summary) + "\n" + self._capture(table)

    def format_batch_result(self, data: Dict[str, Any]) -> str:
        """Show what the batch applied and what failed."""
        result = data.get("result", {}) or {}
        results = result.get("results", []) or []

        summary = (f"[cyan]Batch:[/cyan] {result.get('applied', 0)} applied, "
                   f"{result.get('failed', 0)} failed")
        if result.get("rolledBack"):
            summary += "  [red](rolled back)[/red]"

        if not results:
            return self._capture(summary)

        table = Table(show_lines=False)
        table.add_column("#", style="dim", justify="right", no_wrap=True)
        table.add_column("Operation", style="cyan", no_wrap=True)
        table.add_column("Status", no_wrap=True)
        table.add_column("Detail", overflow="fold")

        for entry in results:
            ok = bool(entry.get("ok"))
            detail = entry.get("error") or ""
            if ok and not detail:
                detail = "ok"
            table.add_row(
                str(entry.get("index", "?")),
                escape(str(entry.get("op", "?"))),
                "[green]ok[/green]" if ok else "[red]failed[/red]",
                escape(str(detail)),
            )

        return self._capture(summary) + "\n" + self._capture(table)

    def format_programs_list(self, data: Dict[str, Any]) -> str:
        """Show the programs of the project and whether they are open."""
        items = data.get("result", [])
        if not isinstance(items, list) or not items:
            return self._capture("[yellow]No programs found[/yellow]")

        title = f"Programs ({len(items)})"
        total = _page_total(data)
        if total is not None and total > len(items):
            title += f" of {total}"

        table = Table(title=title, show_lines=False)
        table.add_column("Name", style="green", no_wrap=True)
        table.add_column("Path", overflow="fold")
        table.add_column("Project", style="cyan", no_wrap=True)
        table.add_column("Version", style="dim", justify="right", no_wrap=True)
        table.add_column("Open", justify="center", no_wrap=True)

        for item in items:
            table.add_row(
                escape(str(item.get("name", "?"))),
                escape(str(item.get("path", ""))),
                escape(str(item.get("project", ""))),
                str(item.get("version", "")),
                "yes" if item.get("isOpen") else "no",
            )

        note = _page_note(data, items)
        if note:
            return self._capture(Group(table, note))

        return self._capture(table)

    def format_patch_result(self, data: Dict[str, Any]) -> str:
        """Show the bytes the assembly would write, and whether they were written."""
        result = data.get("result", {}) or {}
        applied = bool(result.get("applied"))

        lines = [
            f"[cyan]Address:[/cyan] {escape(str(result.get('address', '?')))}",
            f"[cyan]Applied:[/cyan] {'yes' if applied else 'no'}",
            f"[cyan]Length:[/cyan] {result.get('length', '?')}",
            f"[cyan]Before:[/cyan] {escape(str(result.get('beforeHex', '')))}",
            f"[cyan]After:[/cyan] {escape(str(result.get('afterHex', '')))}",
        ]

        assembly = result.get("assembly")
        if assembly:
            lines.append("")
            lines.append("[cyan]Assembly:[/cyan]")
            lines.append(escape(str(assembly)))

        heading = ("[green]Applied.[/green]" if applied else
                   "[yellow]Preview only - nothing was written.[/yellow]")
        return self._capture(heading + "\n" + "\n".join(lines))

    def format_snapshot_info(self, data: Dict[str, Any]) -> str:
        """Show the stored snapshot and the hash it is identified by."""
        result = data.get("result", {}) or {}

        lines = [
            (f"[cyan]Function:[/cyan] {escape(str(result.get('functionName', '?')))} "
             f"@ {escape(str(result.get('functionAddress', '')))}"),
            f"[cyan]Hash:[/cyan] {escape(str(result.get('hash', '')))}",
            f"[cyan]Timestamp:[/cyan] {result.get('timestamp', '?')}",
            f"[cyan]Lines:[/cyan] {result.get('lines', '?')}",
        ]

        return self._capture("\n".join(lines))

    def format_decompile_diff(self, data: Dict[str, Any]) -> str:
        """Show the diff between the snapshot and the current decompilation."""
        result = data.get("result", {}) or {}
        lines = result.get("lines", []) or []

        summary = (f"[cyan]Diff:[/cyan] +{result.get('added', 0)} "
                   f"-{result.get('removed', 0)} ~{result.get('changed', 0)}")
        if result.get("previousHash"):
            summary += f"  [dim]previous {escape(str(result['previousHash']))}[/dim]"

        if not lines:
            return self._capture(summary + "\n[yellow]The decompilation is unchanged[/yellow]")

        rendered = []
        for entry in lines:
            kind = entry.get("type", "equal")
            text = escape(str(entry.get("text", "")))
            if kind == "add":
                rendered.append(f"[green]+ {text}[/green]")
            elif kind == "remove":
                rendered.append(f"[red]- {text}[/red]")
            else:
                rendered.append(f"  {text}")

        return self._capture(summary + "\n" + "\n".join(rendered))

    def format_decompile_job(self, data: Dict[str, Any]) -> str:
        """Show the state of a background decompilation and its result."""
        result = data.get("result", {}) or {}

        lines = [
            f"[cyan]Job:[/cyan] {escape(str(result.get('jobId', '?')))}",
            f"[cyan]Status:[/cyan] {escape(str(result.get('status', '?')))}",
        ]

        error = result.get("error")
        if error:
            lines.append(f"[red]Error:[/red] {escape(str(error))}")

        job_result = result.get("result")
        code = ""
        if isinstance(job_result, dict):
            lines.append(
                f"[cyan]Function:[/cyan] "
                f"{escape(str(job_result.get('functionName', '?')))} "
                f"@ {escape(str(job_result.get('functionAddress', '')))}"
            )
            code = (job_result.get("decompilation") or "").strip()

        output = self._capture("\n".join(lines))
        if code:
            output += "\n" + self._capture(
                Syntax(code, "c", theme="monokai", line_numbers=True, word_wrap=False))
        return output

    def format_struct_suggestions(self, data: Dict[str, Any]) -> str:
        """Show the struct layout the accesses of a function suggest."""
        result = data.get("result", {}) or {}
        function = result.get("function", {}) or {}
        suggestions = result.get("suggestions", []) or []

        header = (f"[cyan]{escape(str(function.get('name', '?')))}[/cyan] @ "
                  f"{escape(str(function.get('address', '')))}  "
                  f"[dim]{len(suggestions)} base(s)[/dim]")

        if not suggestions:
            return self._capture(header + "\n[yellow]No struct layout suggested[/yellow]")

        blocks = []
        for suggestion in suggestions:
            table = Table(show_lines=False, box=box.ASCII)
            table.add_column("Offset", style="cyan", justify="right", no_wrap=True)
            table.add_column("Size", style="dim", justify="right", no_wrap=True)
            table.add_column("Accesses", style="yellow", justify="right", no_wrap=True)
            table.add_column("Type hint", style="green")

            for field in suggestion.get("fields", []) or []:
                table.add_row(
                    str(field.get("offset", "?")),
                    str(field.get("size", "?")),
                    str(field.get("accesses", "?")),
                    escape(str(field.get("typeHint", ""))),
                )

            title = (f"base {escape(str(suggestion.get('base', '?')))} "
                     f"({suggestion.get('totalSize', '?')} bytes, "
                     f"{suggestion.get('accesses', '?')} accesses)")
            blocks.append(Group(title, table))

        return self._capture(header) + "\n" + self._capture(Group(*blocks))

    def format_undo_state(self, data: Dict[str, Any]) -> str:
        """Show what can be undone and redone, and the transaction names."""
        result = data.get("result", {}) or {}

        lines = [
            (f"[cyan]Can undo:[/cyan] {'yes' if result.get('canUndo') else 'no'}  "
             f"[dim]{escape(str(result.get('undoName') or ''))}[/dim]"),
            (f"[cyan]Can redo:[/cyan] {'yes' if result.get('canRedo') else 'no'}  "
             f"[dim]{escape(str(result.get('redoName') or ''))}[/dim]"),
        ]

        undo_stack = result.get("undoStack", []) or []
        redo_stack = result.get("redoStack", []) or []

        if undo_stack:
            lines.append("")
            lines.append("[cyan]Undo stack:[/cyan]")
            lines.extend(f"  {index + 1}. {escape(str(name))}"
                         for index, name in enumerate(undo_stack))

        if redo_stack:
            lines.append("")
            lines.append("[cyan]Redo stack:[/cyan]")
            lines.extend(f"  {index + 1}. {escape(str(name))}"
                         for index, name in enumerate(redo_stack))

        return self._capture("\n".join(lines))

    def format_undo_result(self, data: Dict[str, Any]) -> str:
        """Show the transactions an undo or a redo applied."""
        result = data.get("result", {}) or {}

        undone = result.get("undone")
        redone = result.get("redone")
        if undone is not None:
            names = undone or []
            heading = "[cyan]Undone:[/cyan]"
        else:
            names = redone or []
            heading = "[cyan]Redone:[/cyan]"

        lines = [f"{heading} {len(names)} step(s)"]
        lines.extend(f"  {escape(str(name))}" for name in names)
        lines.append("")
        lines.append(f"[cyan]Can undo:[/cyan] {'yes' if result.get('canUndo') else 'no'}")
        lines.append(f"[cyan]Can redo:[/cyan] {'yes' if result.get('canRedo') else 'no'}")

        return self._capture("\n".join(lines))

    def format_ida(self, data: Dict[str, Any]) -> str:
        """Format an IDA Pro MCP result.

        Args:
            data: Dictionary with ``kind`` and ``data`` keys.

        Returns:
            Formatted string output.
        """
        from ..core import ida_sync as core_ida_sync

        if not isinstance(data, dict):
            data = {}
        kind = str(data.get("kind", "") or "")
        payload = data.get("data", {})
        if not isinstance(payload, dict):
            payload = {"value": payload}

        asm_root = payload.get("asm") if isinstance(payload.get("asm"), dict) else {}

        def _safe_int(value: Any, default: int = 0) -> int:
            if isinstance(value, bool) or value is None:
                return default
            try:
                return int(value)
            except (TypeError, ValueError):
                return default

        def _overflow_banner() -> str | None:
            if payload.get("truncated") or asm_root.get("truncated"):
                dl = f" ({escape(str(payload['download_url']))})" if payload.get("download_url") else ""
                return f"[yellow]truncated{dl}; re-run with --full[/yellow]"
            return None

        def _next_cursor():
            cursor = payload.get("cursor")
            if not isinstance(cursor, dict) and isinstance(asm_root.get("cursor"), dict):
                cursor = asm_root.get("cursor")
            cancelled = isinstance(cursor, dict) and bool(cursor.get("cancelled"))
            if isinstance(cursor, dict) and cursor.get("done") is True:
                return None, cancelled
            raw_nxt = cursor.get("next") if isinstance(cursor, dict) and cursor.get("next") is not None else None
            if raw_nxt is None:
                raw_nxt = payload.get("next_offset") if payload.get("next_offset") is not None else asm_root.get("next_offset")
            nxt = None
            if raw_nxt is not None and not isinstance(raw_nxt, bool):
                try:
                    parsed_nxt = int(raw_nxt)
                    if parsed_nxt > 0:
                        nxt = parsed_nxt
                except (TypeError, ValueError):
                    nxt = None
            return nxt, cancelled

        def _continuation_banners() -> list[str]:
            nxt, cancelled = _next_cursor()
            cursor = payload.get("cursor")
            if not isinstance(cursor, dict) and isinstance(asm_root.get("cursor"), dict):
                cursor = asm_root.get("cursor")
            done_false = isinstance(cursor, dict) and cursor.get("done") is False
            done_true = isinstance(cursor, dict) and cursor.get("done") is True
            more = isinstance(cursor, dict) and cursor.get("more") is True
            incomplete = (done_false or (more and not done_true)) and nxt is None and not cancelled
            out_banners: list[str] = []
            if nxt is not None:
                out_banners.append(f"[dim]Next offset: {escape(str(nxt))} (re-run with --offset {escape(str(nxt))})[/dim]")
            if cancelled:
                out_banners.append("[yellow]query cancelled early before completion[/yellow]")
            elif incomplete:
                out_banners.append("[yellow]pagination stopped early before completion[/yellow]")
            return out_banners

        if kind == "instances":
            raw_instances = payload.get("instances")
            instances = [inst for inst in raw_instances if isinstance(inst, dict)] if isinstance(raw_instances, list) else []
            if not instances:
                return self._capture("[yellow]No running ida-pro-mcp instances found[/yellow]")
            table = Table(title=f"IDA Pro MCP Instances ({len(instances)})", show_lines=False)
            table.add_column("Port", style="cyan", justify="right", no_wrap=True)
            table.add_column("Backend", style="yellow", no_wrap=True)
            table.add_column("Binary", style="green", overflow="fold")
            table.add_column("PID", style="dim", justify="right", no_wrap=True)
            table.add_column("Reachable", justify="center", no_wrap=True)
            table.add_column("State", no_wrap=True)
            for inst in instances:
                health = inst.get("health") if isinstance(inst.get("health"), dict) else {}
                state = health.get("status") or ("ok" if inst.get("reachable") else "offline")
                table.add_row(
                    escape(str(inst.get("port", ""))),
                    escape(str(inst.get("backend", "gui"))),
                    escape(str(inst.get("binary") or health.get("module") or "?")),
                    escape(str(inst.get("pid") or "")),
                    "[green]yes[/green]" if inst.get("reachable") else "[red]no[/red]",
                    escape(str(state)),
                )
            return self._capture(table)

        if kind == "status":
            health = payload.get("health") if isinstance(payload.get("health"), dict) else {}
            meta = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            lines = [
                f"[cyan]IDA MCP endpoint:[/cyan] {escape(str(payload.get('endpoint', '?')))}",
                f"[cyan]Status:[/cyan] {escape(str(health.get('status', '?')))}",
                f"[cyan]Module:[/cyan] {escape(str(meta.get('module') or health.get('module') or '?'))}",
                f"[cyan]IDB path:[/cyan] {escape(str(health.get('idb_path') or '?'))}",
                f"[cyan]Image base:[/cyan] {escape(str(meta.get('base') or health.get('imagebase') or '?'))}",
                f"[cyan]Auto-analysis ready:[/cyan] {escape(str(health.get('auto_analysis_ready')))}",
                f"[cyan]Hex-Rays ready:[/cyan] {escape(str(health.get('hexrays_ready')))}",
            ]
            if meta.get("md5"):
                lines.append(f"[cyan]MD5:[/cyan] {escape(str(meta.get('md5')))}")
            if health.get("busy_tool"):
                lines.append(
                    f"[yellow]Busy tool:[/yellow] {escape(str(health.get('busy_tool')))} "
                    f"({escape(str(health.get('busy_sec', '?')))}s)"
                )
            return self._capture("\n".join(lines))

        if kind == "survey":
            meta = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            stats = payload.get("statistics") if isinstance(payload.get("statistics"), dict) else {}
            fn_count = stats.get("total_functions", stats.get("function_count", "?"))
            str_count = stats.get("total_strings", stats.get("string_count", "?"))
            seg_count = stats.get("total_segments", stats.get("segment_count", "?"))
            lines = [
                f"[cyan]Survey:[/cyan] {escape(str(meta.get('module') or meta.get('path') or '?'))}",
                f"[cyan]MD5:[/cyan] {escape(str(meta.get('md5') or '?'))}",
                f"[cyan]Functions:[/cyan] {escape(str(fn_count))}  "
                f"[cyan]Strings:[/cyan] {escape(str(str_count))}  "
                f"[cyan]Segments:[/cyan] {escape(str(seg_count))}",
            ]
            raw_entries = payload.get("entrypoints")
            entries = [e for e in raw_entries if isinstance(e, dict)] if isinstance(raw_entries, list) else []
            if entries:
                lines.append(f"[cyan]Entrypoints ({len(entries)}):[/cyan] " + ", ".join(
                    escape(str(e.get("name") or e.get("addr"))) for e in entries[:10]
                ))
            if payload.get("_note"):
                lines.append(f"[yellow]{escape(str(payload['_note']))}[/yellow]")
            if (banner := _overflow_banner()):
                lines.append(banner)
            return self._capture("\n".join(lines)) + "\n" + self._capture(
                Syntax(json.dumps(payload, ensure_ascii=False, indent=2, default=str),
                       "json", background_color="default", word_wrap=True)
            )

        if kind == "functions":
            raw_items = payload.get("data")
            items = [fn for fn in raw_items if isinstance(fn, dict)] if isinstance(raw_items, list) else []
            if not items:
                out = self._capture("[yellow]No IDA functions matched[/yellow]")
                for c_banner in _continuation_banners():
                    out += "\n" + self._capture(c_banner)
                if (banner := _overflow_banner()):
                    out += "\n" + self._capture(banner)
                return out
            title = f"IDA Functions ({len(items)}"
            if payload.get("total") is not None:
                title += f" of {escape(str(payload['total']))}"
            title += ")"
            table = Table(title=title, show_lines=False)
            table.add_column("Address", style="cyan", no_wrap=True)
            table.add_column("Name", style="green", overflow="fold")
            table.add_column("Size", style="yellow", justify="right", no_wrap=True)
            for fn in items:
                table.add_row(
                    escape(str(fn.get("addr", "?"))),
                    escape(str(fn.get("name", "?"))),
                    escape(str(fn.get("size", ""))),
                )
            out = self._capture(table)
            for c_banner in _continuation_banners():
                out += "\n" + self._capture(c_banner)
            if (banner := _overflow_banner()):
                out += "\n" + self._capture(banner)
            return out

        if kind == "decompile":
            addr = payload.get("addr", "?")
            lines_meta = payload.get("lines")
            nxt, cancelled = _next_cursor()
            incomplete = core_ida_sync.cursor_incomplete(payload, 0)
            header = f"[cyan]Hex-Rays decompilation:[/cyan] {escape(str(addr))}"
            if lines_meta is not None:
                header += f"  [dim]({escape(str(lines_meta))} lines)[/dim]"
            if payload.get("truncated"):
                header += "  [yellow](truncated)[/yellow]"
            elif nxt is not None or cancelled or incomplete:
                header += "  [yellow](partial)[/yellow]"
            code = str(payload.get("code") or "")
            out = self._capture(header)
            for c_banner in _continuation_banners():
                out += "\n" + self._capture(c_banner)
            if (banner := _overflow_banner()):
                out += "\n" + self._capture(banner)
            if code:
                out += "\n" + self._capture(Syntax(code, "c", theme="monokai", line_numbers=False, word_wrap=False))
            return out

        if kind == "disasm":
            from .. import ida as ida_helper
            addr = payload.get("addr", "?")
            asm_obj = payload.get("asm") if isinstance(payload.get("asm"), dict) else {}
            name = payload.get("name") or asm_obj.get("name") or ""
            nxt, cancelled = _next_cursor()
            incomplete = core_ida_sync.cursor_incomplete(payload, 0)
            header = f"[cyan]IDA disassembly:[/cyan] {escape(str(addr))}"
            if name:
                header += f" ({escape(str(name))})"
            if payload.get("truncated") or asm_obj.get("truncated"):
                header += "  [yellow](truncated)[/yellow]"
            elif nxt is not None or cancelled or incomplete:
                header += "  [yellow](partial)[/yellow]"
            lines = ida_helper.format_disasm_lines(payload)
            body = "\n".join(escape(line) for line in lines) if lines else escape(json.dumps(payload, indent=2, default=str))
            out = self._capture(header) + "\n" + self._capture(body)
            for c_banner in _continuation_banners():
                out += "\n" + self._capture(c_banner)
            if (banner := _overflow_banner()):
                out += "\n" + self._capture(banner)
            return out

        if kind == "xrefs":
            raw_items = payload.get("xrefs")
            if not isinstance(raw_items, list):
                raw_items = payload.get("data")
            items = [xr for xr in raw_items if isinstance(xr, dict)] if isinstance(raw_items, list) else []
            target = payload.get("addr") or payload.get("resolved_addr") or payload.get("target") or "?"
            if not items:
                out = self._capture(f"[yellow]No xrefs for {escape(str(target))}[/yellow]")
                for c_banner in _continuation_banners():
                    out += "\n" + self._capture(c_banner)
                if (banner := _overflow_banner()):
                    out += "\n" + self._capture(banner)
                return out
            table = Table(title=f"IDA Cross-References ({escape(str(target))})", show_lines=False)
            table.add_column("Direction", style="yellow", no_wrap=True)
            table.add_column("Type", style="dim", no_wrap=True)
            table.add_column("Address", style="cyan", no_wrap=True)
            table.add_column("Function", style="green", overflow="fold")
            for xr in items:
                fn = xr.get("fn") or {}
                fn_label = fn.get("name") if isinstance(fn, dict) else ""
                table.add_row(
                    escape(str(xr.get("direction", "to"))),
                    escape(str(xr.get("type", "?"))),
                    escape(str(xr.get("addr", xr.get("from", "?")))),
                    escape(str(fn_label or "")),
                )
            out = self._capture(table)
            for c_banner in _continuation_banners():
                out += "\n" + self._capture(c_banner)
            if (banner := _overflow_banner()):
                out += "\n" + self._capture(banner)
            return out

        if kind == "strings":
            raw_matches = payload.get("matches")
            matches = [m for m in raw_matches if isinstance(m, dict)] if isinstance(raw_matches, list) else []
            if not matches:
                out = self._capture("[yellow]No matching IDA strings[/yellow]")
                for c_banner in _continuation_banners():
                    out += "\n" + self._capture(c_banner)
                if (banner := _overflow_banner()):
                    out += "\n" + self._capture(banner)
                return out
            table = Table(title=f"IDA Strings ({len(matches)})", show_lines=False)
            table.add_column("Address", style="cyan", no_wrap=True)
            table.add_column("String", style="green", overflow="fold")
            for match in matches:
                table.add_row(
                    escape(str(match.get("addr", "?"))),
                    escape(str(match.get("string", ""))),
                )
            out = self._capture(table)
            for c_banner in _continuation_banners():
                out += "\n" + self._capture(c_banner)
            if (banner := _overflow_banner()):
                out += "\n" + self._capture(banner)
            return out

        if kind == "correlate":
            lines = [
                f"[cyan]Ghidra and IDA agree ({escape(str(payload.get('matched_by', '?')))}):[/cyan]",
                f"  Ghidra program:    {escape(str(payload.get('ghidra_program', '?')))}",
                f"  IDA module:        {escape(str(payload.get('ida_module', '?')))}",
                f"  Ghidra image base: {escape(str(payload.get('ghidra_image_base', '?')))}",
                f"  IDA image base:    {escape(str(payload.get('ida_image_base', '?')))}",
                f"  Delta:             {escape(str(payload.get('delta', '0x0')))}",
            ]
            if payload.get("translated_ghidra_address"):
                lines.append(f"  Ghidra address:    {escape(str(payload['translated_ghidra_address']))}")
            if payload.get("translated_ida_address"):
                lines.append(f"  IDA address:       {escape(str(payload['translated_ida_address']))}")
            return self._capture("\n".join(lines))

        if kind == "dry_run":
            lines = ["[yellow]dry run: nothing was sent to IDA Pro MCP[/yellow]"]
            if payload.get("tool"):
                lines.append(f"  Would call: {escape(str(payload['tool']))}")
            if payload.get("arguments") is not None:
                lines.append(f"  Arguments: {escape(json.dumps(payload['arguments'], default=str))}")
            if payload.get("endpoint"):
                lines.append(f"  Endpoint: {escape(str(payload['endpoint']))}")
            return self._capture("\n".join(lines))

        if kind == "sync":
            summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
            results = payload.get("results") if isinstance(payload.get("results"), dict) else {}
            failed_cnt = _safe_int(results.get("failed", 0), 0)
            if payload.get("applied"):
                mode_tag = "[red]applied with failures[/red]" if failed_cnt else "[green]applied[/green]"
            else:
                mode_tag = "[yellow]dry-run preview[/yellow]"
            lines = [
                f"[cyan]IDA sync ({escape(str(payload.get('direction', '?')))}):[/cyan] {mode_tag}",
                f"  Matched functions: {_safe_int(summary.get('matched_functions', 0), 0)}  "
                f"Renames: {_safe_int(summary.get('renames', 0), 0)}  "
                f"Comments: {_safe_int(summary.get('comments', 0), 0)}  "
                f"Signatures: {_safe_int(summary.get('signatures', 0), 0)}  "
                f"Conflicts: {_safe_int(summary.get('conflicts', 0), 0)}",
            ]
            if payload.get("applied"):
                lines.append(
                    f"  Applied: {_safe_int(results.get('applied_renames', 0), 0)} rename(s), "
                    f"{_safe_int(results.get('applied_comments', 0), 0)} comment(s), "
                    f"{_safe_int(results.get('applied_signatures', 0), 0)} signature(s), "
                    f"{failed_cnt} failed"
                )
                shown_fails = 0
                for m_kind in ("renames", "comments", "signatures"):
                    raw_m_items = results.get(m_kind)
                    if not isinstance(raw_m_items, list):
                        continue
                    for item in raw_m_items:
                        if isinstance(item, dict) and (
                            item.get("ok") is False or bool(str(item.get("error") or "").strip())
                        ):
                            lines.append(
                                f"  [red]Failed {m_kind[:-1]}[/red] "
                                f"{escape(str(item.get('addr', '?')))}: "
                                f"{escape(str(item.get('error') or 'rejected'))}"
                            )
                            shown_fails += 1
                            if shown_fails >= 20:
                                break
                    if shown_fails >= 20:
                        break
                if results.get("truncated"):
                    lines.append("  [yellow]truncated; mutation output limit reached[/yellow]")
            if payload.get("truncated") or summary.get("ghidra_truncated") or summary.get("ida_truncated"):
                lines.append("  [yellow]truncated; function listing capped by max_functions or server limit[/yellow]")
            raw_renames = payload.get("renames")
            renames = [op for op in raw_renames if isinstance(op, dict)] if isinstance(raw_renames, list) else []
            if not renames:
                return self._capture("\n".join(lines))
            table = Table(title=f"Function Renames ({len(renames)})", show_lines=False)
            table.add_column("RVA", style="dim", no_wrap=True)
            table.add_column("Target", style="cyan", no_wrap=True)
            table.add_column("Old Name", style="yellow", overflow="fold")
            table.add_column("New Name", style="green", overflow="fold")
            for op in renames[:50]:
                table.add_row(
                    escape(str(op.get("rva", ""))),
                    escape(str(op.get("target_addr", ""))),
                    escape(str(op.get("old_name", ""))),
                    escape(str(op.get("new_name", ""))),
                )
            return self._capture("\n".join(lines)) + "\n" + self._capture(table)

        if kind == "export":
            reused = "yes" if payload.get("reused") else "no"
            lines = [
                f"[cyan]IDA export:[/cyan] {escape(str(payload.get('dir', '?')))}",
                f"  Digest:    {escape(str(payload.get('digest', '?')))}  "
                f"(backend: {escape(str(payload.get('backend', 'mcp')))}, reused: {reused})",
                f"  Binary:    {escape(str(payload.get('binary', '?')))}",
                f"  Functions: {_safe_int(payload.get('functions', 0), 0)}  "
                f"(failed: {_safe_int(payload.get('failed', 0), 0)})",
            ]
            return self._capture("\n".join(lines))

        if kind == "exports":
            raw_exports = payload.get("exports")
            exports = [e for e in raw_exports if isinstance(e, dict)] if isinstance(raw_exports, list) else []
            if not exports:
                return self._capture("[yellow]No cached IDA exports found[/yellow]")
            table = Table(title=f"Cached IDA Exports ({len(exports)})", show_lines=False)
            table.add_column("Digest", style="cyan", no_wrap=True)
            table.add_column("Backend", style="yellow", no_wrap=True)
            table.add_column("Functions", style="green", justify="right", no_wrap=True)
            table.add_column("Failed", style="red", justify="right", no_wrap=True)
            table.add_column("Status", no_wrap=True)
            table.add_column("Binary", overflow="fold")
            for exp in exports:
                st = "streaming" if exp.get("streaming") else "ok"
                table.add_row(
                    escape(str(exp.get("digest", "?"))),
                    escape(str(exp.get("backend", "mcp"))),
                    escape(str(exp.get("functions", 0))),
                    escape(str(exp.get("failed", 0))),
                    st,
                    escape(str(exp.get("binary", ""))),
                )
            return self._capture(table)

        if kind == "export_read":
            art = payload.get("artifact", "c")
            if art == "index":
                raw_records = payload.get("records")
                records = [r for r in raw_records if isinstance(r, dict)] if isinstance(raw_records, list) else []
                table = Table(title=f"IDA Export Index ({len(records)})", show_lines=False)
                table.add_column("Address", style="cyan", no_wrap=True)
                table.add_column("Name", style="green", overflow="fold")
                table.add_column("C", style="dim", overflow="fold")
                table.add_column("ASM", style="dim", overflow="fold")
                table.add_column("Flags", style="yellow", no_wrap=True)
                for rec in records:
                    flags = []
                    if rec.get("c_truncated"):
                        flags.append("c_truncated")
                    if rec.get("asm_truncated"):
                        flags.append("asm_truncated")
                    table.add_row(
                        escape(str(rec.get("addr", "?"))),
                        escape(str(rec.get("name", "?"))),
                        escape(str(rec.get("file_c") or "-")),
                        escape(str(rec.get("file_asm") or "-")),
                        ", ".join(flags),
                    )
                out = self._capture(table)
                if payload.get("truncated"):
                    out += "\n" + self._capture(f"[yellow]{escape('[export truncated: index output truncated by max_bytes]')}[/yellow]")
                return out
            header = f"[cyan]{escape(str(art))}[/cyan] ({escape(str(payload.get('function') or payload.get('digest', '?')))})"
            if payload.get("truncated") or payload.get("c_truncated") or payload.get("asm_truncated"):
                header += "  [yellow](truncated)[/yellow]"
            text = str(payload.get("text") or "")
            banner = ""
            if (payload.get("c_truncated") or payload.get("asm_truncated")) and "[export truncated:" not in text:
                kind_label = "partial disassembly" if payload.get("asm_truncated") else "partial decompilation"
                banner = f"[yellow]{escape(f'[export truncated: {kind_label}]')}[/yellow]"
            if art == "c" and text:
                return self._capture(header) + "\n" + self._capture(Syntax(text, "c", theme="monokai", line_numbers=False)) + (("\n" + self._capture(banner)) if banner else "")
            return self._capture(header) + "\n" + self._capture(escape(text)) + (("\n" + self._capture(banner)) if banner else "")

        return self._capture(Syntax(json.dumps(payload, ensure_ascii=False, indent=2, default=str),
                                    "json", background_color="default", word_wrap=True))

    def format_frida(self, data: Dict[str, Any]) -> str:
        """Format a Frida dynamic instrumentation result."""
        envelope = data if isinstance(data, dict) else {"kind": "unknown", "data": data}
        kind = str(envelope.get("kind") or "")
        payload = envelope.get("data")
        if not isinstance(payload, dict):
            return self._capture(escape(str(payload)))
        if kind == "status":
            cfg = payload.get("config") or {}
            bk = payload.get("backend") or {}
            return self._capture(
                f"[cyan]Frida status:[/cyan] enabled={cfg.get('enabled')} device={escape(str(cfg.get('device', 'local')))} "
                f"available={bk.get('available')} ({escape(str(bk.get('detail', '')))})"
            )
        if kind == "processes":
            procs = payload.get("processes") or []
            table = Table(title=f"Frida Processes ({len(procs)})", show_lines=False)
            table.add_column("PID", style="cyan", justify="right", no_wrap=True)
            table.add_column("Name", style="green", overflow="fold")
            for p in procs[:100]:
                if isinstance(p, dict):
                    table.add_row(escape(str(p.get("pid", "?"))), escape(str(p.get("name", "?"))))
            return self._capture(table)
        if kind == "modules":
            mods = payload.get("modules") or []
            table = Table(title=f"Frida Modules ({len(mods)})", show_lines=False)
            table.add_column("Name", style="cyan", no_wrap=True)
            table.add_column("Base", style="green", no_wrap=True)
            table.add_column("Size", justify="right", no_wrap=True)
            table.add_column("Path", style="dim", overflow="fold")
            for m in mods[:100]:
                if isinstance(m, dict):
                    table.add_row(
                        escape(str(m.get("name", "?"))),
                        escape(str(m.get("base", "?"))),
                        escape(str(m.get("size", "?"))),
                        escape(str(m.get("path", ""))),
                    )
            return self._capture(table)
        if kind == "capture":
            summary = payload.get("summary") or {}
            lines = [
                f"[cyan]Frida capture:[/cyan] {escape(str(payload.get('id', '?')))} ({escape(str(payload.get('target', '?')))})",
                f"  Events: {summary.get('event_count', 0)}  Unique hooks: {summary.get('unique_hooks', 0)}  "
                f"Coverage blocks: {summary.get('coverage_block_count', 0)}  Truncated: {bool(payload.get('truncated'))}",
            ]
            if payload.get("path"):
                lines.append(f"  Saved: {escape(str(payload['path']))}")
            return self._capture("\n".join(lines))
        if kind == "captures":
            items = payload.get("captures") or []
            if not items:
                return self._capture("[yellow]No saved Frida captures found[/yellow]")
            table = Table(title=f"Saved Frida Captures ({len(items)})", show_lines=False)
            table.add_column("ID", style="cyan", no_wrap=True)
            table.add_column("Target", style="green", overflow="fold")
            table.add_column("Events", justify="right", no_wrap=True)
            table.add_column("Hooks", justify="right", no_wrap=True)
            table.add_column("Coverage", justify="right", no_wrap=True)
            for item in items:
                if isinstance(item, dict):
                    table.add_row(
                        escape(str(item.get("id", "?"))),
                        escape(str(item.get("target", "?"))),
                        escape(str(item.get("event_count", 0))),
                        escape(str(item.get("unique_hooks", 0))),
                        escape(str(item.get("coverage_block_count", 0))),
                    )
            return self._capture(table)
        if kind == "compare":
            lines = [
                f"[cyan]Frida capture diff:[/cyan] {escape(str(payload.get('capture_a', '?')))} vs {escape(str(payload.get('capture_b', '?')))}",
                f"  Only in A: {escape(str(payload.get('only_in_a') or []))}",
                f"  Only in B: {escape(str(payload.get('only_in_b') or []))}",
                f"  Count deltas: {len(payload.get('call_count_deltas') or [])}  Retval diffs: {len(payload.get('retval_diffs') or [])}",
            ]
            return self._capture("\n".join(lines))
        if kind == "correlate":
            anns = payload.get("annotations") or []
            lines = [
                f"[cyan]Frida -> Ghidra correlation:[/cyan] {escape(str(payload.get('capture_id', '?')))} "
                f"(base={escape(str(payload.get('ghidra_image_base', '?')))})",
                f"  Matched annotations: {payload.get('matched_annotations', len(anns))}  "
                f"Applied comments: {payload.get('applied_comments', 0)}  "
                f"Coverage blocks: {payload.get('coverage_block_count', 0)}",
            ]
            for ann in anns[:20]:
                if isinstance(ann, dict):
                    lines.append(f"  {escape(str(ann.get('static_addr')))} ({escape(str(ann.get('function') or '-'))}): {escape(str(ann.get('comment', '')))}")
            return self._capture("\n".join(lines))
        if kind == "dump_memory":
            return self._capture(
                f"[cyan]Frida memory dump:[/cyan] {escape(str(payload.get('address', '?')))} "
                f"({payload.get('actual_size', 0)} bytes, sha256={escape(str(payload.get('sha256', '')))[:16]}...) -> {escape(str(payload.get('path', '?')))}"
            )
        return self._capture(Syntax(json.dumps(payload, ensure_ascii=False, indent=2, default=str),
                                    "json", background_color="default", word_wrap=True))

    def format_emu(self, data: Dict[str, Any]) -> str:
        """Format a micro-emulator sandbox result."""
        envelope = data if isinstance(data, dict) else {"kind": "unknown", "data": data}
        kind = str(envelope.get("kind") or "")
        payload = envelope.get("data")
        if not isinstance(payload, dict):
            return self._capture(escape(str(payload)))
        if kind == "status":
            cfg = payload.get("config") or {}
            bk = payload.get("backend") or {}
            return self._capture(
                f"[cyan]Emulator status:[/cyan] enabled={cfg.get('enabled')} max_steps={cfg.get('max_steps')} "
                f"available={bk.get('available')} ({escape(str(bk.get('detail', '')))})"
            )
        if kind in ("run", "function", "trace_values"):
            lines = [
                f"[cyan]Emulation ({escape(str(payload.get('arch', '?')))}):[/cyan] "
                f"stop={escape(str(payload.get('stop_reason', '?')))} steps={payload.get('steps', 0)} "
                f"{escape(str(payload.get('return_reg', 'ret')))}={escape(str(payload.get('return_value')))}"
            ]
            if payload.get("function"):
                lines.append(f"  Function: {escape(str(payload['function']))}  comment_applied={bool(payload.get('comment_applied'))}")
            for s in (payload.get("decoded_strings") or [])[:20]:
                if isinstance(s, dict):
                    lines.append(f"  [{escape(str(s.get('encoding', 'ascii')))}] {escape(str(s.get('address', '?')))}: {escape(str(s.get('text', '')))}")
            for dr in (payload.get("dirty_regions") or [])[:10]:
                if isinstance(dr, dict):
                    lines.append(f"  dirty {escape(str(dr.get('address', '?')))} ({dr.get('size', 0)}B): {escape(str(dr.get('hex_preview', '')))}")
            if payload.get("fault"):
                lines.append(f"  [yellow]Fault:[/yellow] {escape(str(payload['fault']))}")
            return self._capture("\n".join(lines))
        return self._capture(Syntax(json.dumps(payload, ensure_ascii=False, indent=2, default=str),
                                    "json", background_color="default", word_wrap=True))

    def format_triage(self, data: Dict[str, Any]) -> str:
        """Render deep binary layout, capa, FLOSS, and firmware extraction responses."""
        kind = (data or {}).get("kind", "")
        payload = (data or {}).get("data", data)
        if not isinstance(payload, dict):
            return self._capture(str(payload))
        if kind == "status":
            lines = ["[bold]Deep Triage Backends:[/bold]"]
            lines.append(f"  builtin headers: {'[green]yes[/green]' if payload.get('builtin_header_parser') else '[red]no[/red]'}")
            for name in ("lief", "capa", "floss", "unblob", "binwalk"):
                info = payload.get(name) or {}
                avail = bool(info.get("available")) if isinstance(info, dict) else bool(info)
                tag = "[green]available[/green]" if avail else "[yellow]missing[/yellow]"
                extra = ""
                if isinstance(info, dict):
                    if info.get("version"):
                        extra = f" (v{escape(str(info['version']))})"
                    elif info.get("cli"):
                        extra = f" ({escape(str(info['cli']))})"
                lines.append(f"  {name}: {tag}{extra}")
            return self._capture("\n".join(lines))
        if kind == "layout":
            mit = payload.get("mitigations") or {}
            mit_str = ", ".join(f"{k}={v}" for k, v in mit.items()) if isinstance(mit, dict) else ""
            lines = [
                f"[bold]Layout[/bold] ({escape(str(payload.get('backend', 'builtin')))}): "
                f"{escape(str(payload.get('format', '?')))} {escape(str(payload.get('arch', '?')))} "
                f"{payload.get('bits', 0)}-bit {escape(str(payload.get('endian', '')))}",
                f"  Entry: {escape(str(payload.get('entry_point', '0x0')))}  Base: {escape(str(payload.get('image_base', '0x0')))}",
                f"  Sections: {payload.get('sections_count', 0)}  Libraries: {payload.get('libraries_count', 0)}  "
                f"Imports: {payload.get('imports_count', 0)}  Exports: {payload.get('exports_count', 0)}",
            ]
            if mit_str:
                lines.append(f"  Mitigations: {escape(mit_str)}")
            return self._capture("\n".join(lines))
        if kind == "capa":
            lines = [
                f"[bold]capa[/bold]: {payload.get('rules_total', 0)} capabilities "
                f"(returned={payload.get('returned', 0)})",
            ]
            for cap in (payload.get("capabilities") or [])[:15]:
                lines.append(
                    f"  - [{escape(str(cap.get('namespace', '')))}] {escape(str(cap.get('name', '')))} "
                    f"(matches={cap.get('matches', 0)})"
                )
            return self._capture("\n".join(lines))
        if kind == "floss":
            counts = payload.get("counts") or {}
            lines = [
                f"[bold]FLOSS[/bold]: total={payload.get('total', 0)} "
                f"(decoded={counts.get('decoded', 0)}, stack={counts.get('stack', 0)}, "
                f"tight={counts.get('tight', 0)}, static={counts.get('static', 0)})",
            ]
            for bucket in ("decoded", "stack", "tight"):
                for item in (payload.get(bucket) or [])[:10]:
                    lines.append(f"  [{bucket}] {escape(str(item.get('string', '')))}")
            return self._capture("\n".join(lines))
        if kind == "extract":
            lines = [
                f"[bold]Extracted[/bold] ({escape(str(payload.get('backend', '?')))}): "
                f"{payload.get('total_files', 0)} files ({payload.get('total_bytes', 0)} bytes) "
                f"-> {escape(str(payload.get('output_dir', '')))}",
                f"  Executables found: {len(payload.get('executables') or [])}  "
                f"Symlinks skipped: {len(payload.get('symlinks_skipped') or [])}  "
                f"Unsafe skipped: {len(payload.get('unsafe_entries') or [])}",
            ]
            for exe in (payload.get("executables") or [])[:10]:
                lines.append(f"  - [{escape(str(exe.get('format', '')))}] {escape(str(exe.get('path', '')))}")
            return self._capture("\n".join(lines))
        return self._capture(Syntax(json.dumps(payload, ensure_ascii=False, indent=2, default=str),
                                    "json", background_color="default", word_wrap=True))
