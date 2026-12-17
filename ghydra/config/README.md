# Ghydra Configuration (`ghydra/config`)

## Overview
Configuration defaults and persistent `~/.ghydra/config.json` loader/saver shared by the CLI and gateway.

## Interface
<details>
<summary>Expand interface (10 items)</summary>

- __all__ exporting ConfigManager and GhidraConfig [ghydra/config/__init__.py:__all__]
- class ConfigManager with CONFIG_DIR (Path.home() / '.ghydra') and CONFIG_FILE (CONFIG_DIR / 'config.json') [ghydra/config/config_manager.py:ConfigManager]
- ConfigManager.load(cls, verbose: bool = False) -> GhidraConfig [ghydra/config/config_manager.py:ConfigManager.load]
- ConfigManager.save(cls, config: GhidraConfig, verbose: bool = False) [ghydra/config/config_manager.py:ConfigManager.save]
- ConfigManager.init_config(cls, force: bool = False) -> bool [ghydra/config/config_manager.py:ConfigManager.init_config]
- ConfigManager.get_config_path(cls) -> Path [ghydra/config/config_manager.py:ConfigManager.get_config_path]
- @dataclass class GhidraConfig(..., frida_enabled=None, frida_device='local', frida_allow_remote=None, frida_allow_usb=None, frida_allow_custom_script=None, emu_enabled=None, emu_max_steps=100000, emu_timeout_sec=10.0, emu_backend='auto') [ghydra/config/defaults.py:GhidraConfig]
- GhidraConfig.to_dict(self) -> Dict[str, Any] [ghydra/config/defaults.py:GhidraConfig.to_dict]
- GhidraConfig.x64dbg_section(self), ida_section(self), frida_section(self), and emu_section(self) -> Dict[str, Any] [ghydra/config/defaults.py:GhidraConfig.x64dbg_section], [ghydra/config/defaults.py:GhidraConfig.ida_section], [ghydra/config/defaults.py:GhidraConfig.frida_section], [ghydra/config/defaults.py:GhidraConfig.emu_section]
- GhidraConfig.from_dict(cls, data: Dict[str, Any]) -> GhidraConfig [ghydra/config/defaults.py:GhidraConfig.from_dict]

</details>

## Invariants
- ConfigManager.load filters loaded JSON keys to a fixed valid_keys allowlist, returns default GhidraConfig() if CONFIG_FILE is missing or on unexpected Exception, and raises GhidraConfigError on json.JSONDecodeError or TypeError [ghydra/config/config_manager.py:ConfigManager.load]
- ConfigManager.init_config refuses to overwrite an existing CONFIG_FILE unless force=True (returns False) [ghydra/config/config_manager.py:ConfigManager.init_config]
- GhidraConfig.to_dict nests kuna_enabled/kuna_path under 'kuna', x64dbg_* under 'x64dbg', ida_* under 'ida', frida_* under 'frida', and emu_* under 'emu' rather than emitting flat keys [ghydra/config/defaults.py:GhidraConfig.to_dict]
- GhidraConfig.from_dict discards unknown keys not in __dataclass_fields__, treats non-dict 'kuna'/'x64dbg'/'ida' values as empty dicts, converts 'kuna.enabled'/'ida.enabled'/'ida.allow_remote'/'ida.allow_unsafe' via truthy() when non-None, and coerces 'x64dbg.port'/'ida.port' via int() falling back to 0 on TypeError/ValueError [ghydra/config/defaults.py:GhidraConfig.from_dict]
- GhidraConfig.x64dbg_section and ida_section emit only configured non-empty/non-None section keys [ghydra/config/defaults.py:GhidraConfig.x64dbg_section], [ghydra/config/defaults.py:GhidraConfig.ida_section]

## Side Effects
- ConfigManager.load reads CONFIG_FILE from disk and writes diagnostic/warning messages to sys.stderr when verbose=True or when a non-JSON/TypeError exception is caught [ghydra/config/config_manager.py:ConfigManager.load]
- ConfigManager.save creates CONFIG_DIR (~/.ghydra) via mkdir(parents=True, exist_ok=True), writes indented JSON to CONFIG_FILE, writes to sys.stderr when verbose=True, and wraps IOError/OSError as GhidraConfigError [ghydra/config/config_manager.py:ConfigManager.save]
- ConfigManager.init_config invokes ConfigManager.save(config, verbose=True), creating CONFIG_DIR/CONFIG_FILE on disk and printing to sys.stderr when writing defaults [ghydra/config/config_manager.py:ConfigManager.init_config]

## Verification
- Run: `python3 run_tests.py --no-ghidra`
