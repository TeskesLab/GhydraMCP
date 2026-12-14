"""The combined MCP client configuration — Phase 2 of the unification plan.

The plan's Phase 2 is "one agent surface": a single client configuration that
registers both servers, with the two sides separately toggleable and the tool
groups opt-in rather than all-or-nothing. This module builds that configuration; the
`ghydra mcp-config` command writes it.

Two entries, because the two servers are reached differently:

* **ghydra** — a stdio MCP server (`bridge_mcp_hydra.py`, run through `uv`), with the
  tool groups and the instance address in its environment;
* **x64dbg** — an HTTP MCP server inside the debugger, reached by URL with a bearer
  token.

The token is a secret and this module treats it as one: it is written into a file
when the caller asks for a file, and it is **masked** in anything printed. A CLI
that echoes a bearer token into a terminal is a CLI that puts it in a shell history
file.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from . import ida as ida_helper
from . import x64dbg as debugger

#: The workflow groups the bridge can register (`GHYDRA_TOOL_GROUPS`).
#:
#: Checked against `contract/tools.json` by the `--mcp-config` suite, so a group
#: that is added to the bridge and not here fails the build instead of producing a
#: configuration that silently drops tools.
TOOL_GROUPS = ("core", "functions", "data", "types", "scripts", "headless",
               "kuna", "x64dbg", "ida", "runbook", "fleet")

#: The bridge, next to the package.
BRIDGE_NAME = "bridge_mcp_hydra.py"

#: What a masked token looks like in text output.
MASK = "***"


def bridge_path() -> str:
    """The bridge script: next to the package in a checkout, one level up."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), BRIDGE_NAME)


def parse_groups(groups: Optional[str]) -> List[str]:
    """A comma-separated group list, validated against the bridge's groups."""
    if groups is None:
        return []
    names = [name.strip() for name in str(groups).split(",") if name.strip()]
    unknown = [name for name in names if name not in TOOL_GROUPS]
    if unknown:
        raise ValueError(
            f"unknown tool group(s): {', '.join(unknown)}; "
            f"the groups are: {', '.join(TOOL_GROUPS)}")
    return names


def bridge_entry(groups: Optional[List[str]] = None,
                 host: Optional[str] = None,
                 state_dir: Optional[str] = None) -> Dict[str, Any]:
    """The stdio entry: the bridge, run through `uv` when it is there.

    Only variables the bridge actually reads are set. There is no port variable:
    the bridge discovers the instances by scanning, and a configuration that named
    one would be describing a mechanism that does not exist.
    """
    script = bridge_path()
    environment: Dict[str, str] = {}
    if groups:
        environment["GHYDRA_TOOL_GROUPS"] = ",".join(groups)
    if host:
        environment["GHIDRA_HYDRA_HOST"] = str(host)
    if state_dir:
        environment["GHYDRA_STATE_DIR"] = str(state_dir)

    if shutil.which("uv"):
        entry: Dict[str, Any] = {"command": "uv",
                                 "args": ["run", "--script", script]}
    else:
        # A machine without uv can still run the bridge: it is one Python file
        # with inline dependencies, and pip installs them.
        entry = {"command": sys.executable or "python3", "args": [script]}
    if environment:
        entry["env"] = environment
    return entry


def debugger_entry(settings: Optional[dict] = None) -> Tuple[Optional[Dict[str, Any]],
                                                            Optional[str]]:
    """The HTTP entry for the debugger's own MCP server, or the reason there is none.

    The debugger has no stdio: its server lives inside the plugin and answers HTTP
    with a bearer token. Without a token there is no way to talk to it (the client
    would only get `401`), so the entry is left out and the reason is returned —
    a configuration that names a server nobody can authenticate against is worse
    than one that says what is missing.
    """
    resolved = debugger.resolve_config(settings)
    token = resolved.get("token") or ""
    if not token:
        return None, ("the x64dbg token is unknown: point at the installation with "
                      "`\"x64dbg\": {\"path\": ...}` in ~/.ghydra/config.json, or set "
                      f"{debugger.ENV_TOKEN}")
    url = f"http://{resolved['host']}:{int(resolved['port'])}/"
    return {"type": "http", "url": url,
            "headers": {"Authorization": f"Bearer {token}"}}, None


def ida_entry(settings: Optional[dict] = None) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The HTTP entry for ``mrexodia/ida-pro-mcp``, or the reason it was omitted."""
    resolved = ida_helper.resolve_config(settings)
    if not resolved.get("enabled"):
        return None, (
            'the IDA integration is disabled: enable it with GHYDRA_IDA=1 or '
            '"ida": {"enabled": true} in ~/.ghydra/config.json'
        )
    raw_url = resolved.get("url")
    if not raw_url:
        raw_env_port = os.environ.get(ida_helper.ENV_PORT)
        if raw_env_port is not None and raw_env_port.strip() != "":
            raw_port: Any = raw_env_port.strip()
        elif isinstance(settings, dict) and "port" in settings:
            raw_port = settings.get("port")
        else:
            raw_port = resolved.get("port")
        if isinstance(raw_port, bool):
            return None, f"invalid IDA port {raw_port!r}"
        if raw_port in (None, "") or (raw_port == 0 and not isinstance(raw_port, str)):
            port_num = ida_helper.DEFAULT_PORT
        else:
            try:
                port_num = int(raw_port)
            except (TypeError, ValueError):
                return None, f"invalid IDA port {raw_port!r}"
            if not (1 <= port_num <= 65535):
                return None, f"invalid IDA port {port_num}; expected 1-65535"
        raw_url = ida_helper.core_ida_sync.format_endpoint_url(
            ida_helper.connectable_host(resolved.get("host")),
            port_num,
        )
    try:
        endpoint = ida_helper.validate_endpoint_url(
            raw_url,
            allow_remote=bool(resolved.get("allow_remote")),
            allow_unsafe=bool(resolved.get("allow_unsafe")),
        )
    except (ida_helper.IDAError, ValueError) as exc:
        return None, str(exc)
    return {"type": "http", "url": endpoint}, None


#: The console script the gateway is served by. It is its own entry point on
#: purpose: an MCP server on stdio must own stdout, and the CLI's root command
#: discovers instances and prints.
GATEWAY_SCRIPT = "ghydra-gateway"


def gateway_entry(host: Optional[str] = None) -> Dict[str, Any]:
    """The single entry: the gateway server, which fronts both plugins.

    No group variable here: the gateway serves the five workflow tools and reads no
    group list, so writing one would be a setting that does nothing.
    """
    environment: Dict[str, str] = {}
    if host:
        environment["GHIDRA_HYDRA_HOST"] = str(host)
    entry: Dict[str, Any] = {"command": GATEWAY_SCRIPT, "args": []}
    if environment:
        entry["env"] = environment
    return entry


def build(groups: Optional[List[str]] = None,
          settings: Optional[dict] = None,
          include_debugger: bool = True,
          include_ida: bool = False,
          ida_settings: Optional[dict] = None,
          gateway: bool = False,
          host: Optional[str] = None,
          state_dir: Optional[str] = None) -> Dict[str, Any]:
    """The combined configuration, in the shape clients already understand.

    `mcpServers` is the de-facto standard (Claude Desktop, Cursor, Cline, 5ire);
    the two entries use the transports each server actually speaks.
    """
    if gateway:
        # One server, both sides: the tools are `target_*`, and the workflows that
        # need both plugins are a single call.
        return {"mcpServers": {"ghydra-gateway": gateway_entry(host=host)}}
    document: Dict[str, Any] = {"mcpServers": {"ghydra": bridge_entry(
        groups=groups, host=host, state_dir=state_dir)}}
    notes: List[str] = []
    if include_debugger:
        entry, reason = debugger_entry(settings)
        if entry is not None:
            document["mcpServers"]["x64dbg"] = entry
        elif reason:
            notes.append(reason)
    if include_ida:
        entry, reason = ida_entry(ida_settings)
        if entry is not None:
            document["mcpServers"]["ida-pro-mcp"] = entry
        elif reason:
            notes.append(reason)
    if notes:
        # A note is not part of the client's schema; it travels beside it, and the
        # human-facing summary prints it.
        document["_notes"] = notes
    return document


def _redact_url_userinfo(url: str) -> str:
    raw = str(url or "")
    if "@" not in raw:
        return raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    if parts.username is None and parts.password is None:
        return raw
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    hostport = f"{host}:{parts.port}" if parts.port is not None else host
    netloc = f"{MASK}@{hostport}" if hostport else MASK
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def summary(document: Dict[str, Any], include_secrets: bool = False) -> List[str]:
    """The lines a terminal gets: what is registered, and why something is not."""
    lines = []
    servers = document.get("mcpServers") or {}
    for name in sorted(servers):
        entry = servers[name]
        if entry.get("url"):
            url = entry["url"] if include_secrets else _redact_url_userinfo(entry["url"])
            token = (entry.get("headers") or {}).get("Authorization", "")
            shown = token if include_secrets else (
                token.split(" ", 1)[0] + " " + MASK if token else "")
            lines.append(f"{name}: http {url}"
                         + (f" ({shown})" if shown else ""))
        else:
            command = entry.get("command", "")
            arguments = " ".join(entry.get("args") or [])
            groups = (entry.get("env") or {}).get("GHYDRA_TOOL_GROUPS")
            lines.append(f"{name}: stdio {command} {arguments}".rstrip()
                         + (f"  [groups: {groups}]" if groups else ""))
    for note in document.get("_notes") or []:
        lines.append(f"note: {note}")
    return lines


def mask(document: Dict[str, Any]) -> Dict[str, Any]:
    """The same document with every bearer token and URL userinfo replaced by the mask."""
    masked = json.loads(json.dumps(document))
    for entry in (masked.get("mcpServers") or {}).values():
        if not isinstance(entry, dict):
            continue
        if entry.get("url"):
            entry["url"] = _redact_url_userinfo(str(entry["url"]))
        headers = entry.get("headers")
        if isinstance(headers, dict) and "Authorization" in headers:
            scheme = str(headers["Authorization"]).split(" ", 1)[0]
            headers["Authorization"] = f"{scheme} {MASK}"
    return masked


def write(document: Dict[str, Any], path: str) -> str:
    """Write the configuration, and say where it went.

    The `_notes` are for the human, not for the client: a strict client may refuse
    a key it does not know, so they stay out of the file (the command prints them).
    """
    payload = {key: value for key, value in document.items()
               if not key.startswith("_")}
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    # The file holds a bearer token with debugger control: on POSIX, make it
    # readable by its owner only. On Windows the ACL is inherited, and chmod is a
    # no-op there, which is why this is not an error when it fails.
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path