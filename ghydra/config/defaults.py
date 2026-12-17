"""Default configuration values for GhydraMCP CLI."""

from dataclasses import dataclass, asdict
from typing import Any, Dict, Optional

from ..utils.validators import truthy


@dataclass
class GhidraConfig:
    """Configuration for GhydraMCP CLI.

    Attributes:
        default_host: Default Ghidra host
        default_port: Default Ghidra port
        timeout: HTTP request timeout in seconds
        use_colors: Enable colored output
        page_output: Enable paging for long output
        max_pagination: Maximum items per page
        kuna_enabled: Enable the Kuna decompiler integration; None means the
            environment decides
        kuna_path: Path to the kuna executable
        ghidra_home: Path of the Ghidra installation; empty means it is
            looked for
        java_home: Path of the JDK Ghidra runs on; empty means it is looked
            for
        x64dbg_host: Where the x64dbg MCP server is; empty means the default
        x64dbg_port: The port of the x64dbg MCP server; 0 means the default
        x64dbg_token: The bearer token the x64dbg plugin wants
        x64dbg_path: The x64dbg installation, where the plugin's own
            mcp_config.json - and with it the token - is found
    """

    default_host: str = "localhost"
    default_port: int = 8192
    timeout: int = 900
    use_colors: bool = True
    page_output: bool = True
    max_pagination: int = 100
    kuna_enabled: Optional[bool] = None
    kuna_path: str = ""
    ghidra_home: str = ""
    java_home: str = ""
    x64dbg_host: str = ""
    x64dbg_port: int = 0
    x64dbg_token: str = ""
    x64dbg_path: str = ""
    ida_enabled: Optional[bool] = None
    ida_host: str = ""
    ida_port: Any = 0
    ida_url: str = ""
    ida_allow_remote: Optional[bool] = None
    ida_allow_unsafe: Optional[bool] = None
    frida_enabled: Optional[bool] = None
    frida_device: str = "local"
    frida_allow_remote: Optional[bool] = None
    frida_allow_usb: Optional[bool] = None
    frida_allow_custom_script: Optional[bool] = None
    emu_enabled: Optional[bool] = None
    emu_max_steps: int = 100000
    emu_timeout_sec: float = 10.0
    emu_backend: str = "auto"

    def to_dict(self) -> Dict[str, Any]:
        """Convert config to dictionary.

        The Kuna and the x64dbg settings live under their own sections, so the
        file reads {"kuna": {...}, "x64dbg": {...}} rather than flat keys.
        """
        data = asdict(self)
        enabled = data.pop("kuna_enabled")
        path = data.pop("kuna_path")
        data["kuna"] = {"enabled": enabled, "path": path}
        data["x64dbg"] = {
            "host": data.pop("x64dbg_host"),
            "port": data.pop("x64dbg_port"),
            "token": data.pop("x64dbg_token"),
            "path": data.pop("x64dbg_path"),
        }
        data["ida"] = {
            "enabled": data.pop("ida_enabled"),
            "host": data.pop("ida_host"),
            "port": data.pop("ida_port"),
            "url": data.pop("ida_url"),
            "allow_remote": data.pop("ida_allow_remote"),
            "allow_unsafe": data.pop("ida_allow_unsafe"),
        }
        data["frida"] = {
            "enabled": data.pop("frida_enabled"),
            "device": data.pop("frida_device"),
            "allow_remote": data.pop("frida_allow_remote"),
            "allow_usb": data.pop("frida_allow_usb"),
            "allow_custom_script": data.pop("frida_allow_custom_script"),
        }
        data["emu"] = {
            "enabled": data.pop("emu_enabled"),
            "max_steps": data.pop("emu_max_steps"),
            "timeout_sec": data.pop("emu_timeout_sec"),
            "backend": data.pop("emu_backend"),
        }
        return data

    def ida_section(self) -> Dict[str, Any]:
        """The IDA Pro MCP settings passed to `ghydra.ida.resolve_config`."""
        section: Dict[str, Any] = {}
        if self.ida_enabled is not None:
            section["enabled"] = self.ida_enabled
        if self.ida_host:
            section["host"] = self.ida_host
        if self.ida_port is not None and (
            isinstance(self.ida_port, (bool, str)) or self.ida_port != 0
        ):
            section["port"] = self.ida_port
        if self.ida_url:
            section["url"] = self.ida_url
        if self.ida_allow_remote is not None:
            section["allow_remote"] = self.ida_allow_remote
        if self.ida_allow_unsafe is not None:
            section["allow_unsafe"] = self.ida_allow_unsafe
        return section

    def frida_section(self) -> Dict[str, Any]:
        """The Frida settings passed to `ghydra.frida.resolve_config`."""
        section: Dict[str, Any] = {}
        if self.frida_enabled is not None:
            section["enabled"] = self.frida_enabled
        if self.frida_device:
            section["device"] = self.frida_device
        if self.frida_allow_remote is not None:
            section["allow_remote"] = self.frida_allow_remote
        if self.frida_allow_usb is not None:
            section["allow_usb"] = self.frida_allow_usb
        if self.frida_allow_custom_script is not None:
            section["allow_custom_script"] = self.frida_allow_custom_script
        return section

    def emu_section(self) -> Dict[str, Any]:
        """The micro-emulator settings passed to `ghydra.emu.resolve_config`."""
        section: Dict[str, Any] = {}
        if self.emu_enabled is not None:
            section["enabled"] = self.emu_enabled
        if self.emu_max_steps:
            section["max_steps"] = self.emu_max_steps
        if self.emu_timeout_sec:
            section["timeout_sec"] = self.emu_timeout_sec
        if self.emu_backend:
            section["backend"] = self.emu_backend
        return section

    def x64dbg_section(self) -> Dict[str, Any]:
        """The x64dbg settings as the section `ghydra.x64dbg.resolve_config` takes.

        The file nests them under "x64dbg" and the object keeps them flat; a caller
        that read an attribute named `x64dbg` got None and silently ignored the
        configuration. This is the one place that knows the four keys.
        """
        section: Dict[str, Any] = {}
        if self.x64dbg_host:
            section["host"] = self.x64dbg_host
        if self.x64dbg_port:
            section["port"] = self.x64dbg_port
        if self.x64dbg_token:
            section["token"] = self.x64dbg_token
        if self.x64dbg_path:
            section["path"] = self.x64dbg_path
        return section

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GhidraConfig":
        """Create config from dictionary."""
        values = dict(data)
        section = values.pop("kuna", None)
        if not isinstance(section, dict):
            section = {}
        x64dbg = values.pop("x64dbg", None)
        if not isinstance(x64dbg, dict):
            x64dbg = {}
        ida = values.pop("ida", None)
        if not isinstance(ida, dict):
            ida = {}
        frida = values.pop("frida", None)
        if not isinstance(frida, dict):
            frida = {}
        emu = values.pop("emu", None)
        if not isinstance(emu, dict):
            emu = {}

        known = {f for f in cls.__dataclass_fields__}
        config = cls(**{k: v for k, v in values.items() if k in known})

        if section.get("enabled") is not None:
            config.kuna_enabled = truthy(section["enabled"])
        if section.get("path"):
            config.kuna_path = str(section["path"])

        if x64dbg.get("host"):
            config.x64dbg_host = str(x64dbg["host"])
        if x64dbg.get("port"):
            try:
                config.x64dbg_port = int(x64dbg["port"])
            except (TypeError, ValueError):
                config.x64dbg_port = 0
        if x64dbg.get("token"):
            config.x64dbg_token = str(x64dbg["token"])
        if x64dbg.get("path"):
            config.x64dbg_path = str(x64dbg["path"])

        if ida.get("enabled") is not None:
            config.ida_enabled = truthy(ida["enabled"])
        if ida.get("host"):
            config.ida_host = str(ida["host"])
        raw_port = ida.get("port")
        if raw_port is not None and raw_port != "":
            if isinstance(raw_port, bool):
                # int(True) would become port 1; keep the raw value (True or
                # False) so the downstream boolean-port validation still sees it.
                config.ida_port = raw_port
            elif isinstance(raw_port, str) and raw_port.strip() == "0":
                config.ida_port = raw_port
            else:
                try:
                    config.ida_port = int(raw_port)
                except (TypeError, ValueError):
                    config.ida_port = raw_port
        if ida.get("url"):
            config.ida_url = str(ida["url"])
        if ida.get("allow_remote") is not None:
            config.ida_allow_remote = truthy(ida["allow_remote"])
        if ida.get("allow_unsafe") is not None:
            config.ida_allow_unsafe = truthy(ida["allow_unsafe"])

        if frida.get("enabled") is not None:
            config.frida_enabled = truthy(frida["enabled"])
        if frida.get("device"):
            config.frida_device = str(frida["device"])
        if frida.get("allow_remote") is not None:
            config.frida_allow_remote = truthy(frida["allow_remote"])
        if frida.get("allow_usb") is not None:
            config.frida_allow_usb = truthy(frida["allow_usb"])
        if frida.get("allow_custom_script") is not None:
            config.frida_allow_custom_script = truthy(frida["allow_custom_script"])

        if emu.get("enabled") is not None:
            config.emu_enabled = truthy(emu["enabled"])
        if emu.get("max_steps") not in (None, "") and not isinstance(emu.get("max_steps"), bool):
            try:
                config.emu_max_steps = int(emu["max_steps"])
            except (TypeError, ValueError):
                pass
        if emu.get("timeout_sec") not in (None, "") and not isinstance(emu.get("timeout_sec"), bool):
            try:
                config.emu_timeout_sec = float(emu["timeout_sec"])
            except (TypeError, ValueError):
                pass
        if emu.get("backend"):
            config.emu_backend = str(emu["backend"])

        return config
