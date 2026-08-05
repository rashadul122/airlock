"""Step 1 - discovery.

Enumerate every MCP server this machine is configured to launch, from every
config source, and decide which ones the probe can actually start.

Security note: this module records env variable *names* only. Values are never
read into memory, logged, or written to disk. The probe deliberately replaces
them with canaries later (see canary.py), so a real credential is never the
thing we watch for leaks.
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Iterable, List, Optional, Tuple

HOME = os.path.expanduser("~")


@dataclass
class ServerSpec:
    name: str
    scope: str
    source: str
    transport: str
    command: Optional[str] = None
    args: List[str] = field(default_factory=list)
    env_keys: List[str] = field(default_factory=list)
    cwd: Optional[str] = None
    url: Optional[str] = None
    launchable: bool = False
    skip_reason: Optional[str] = None

    @property
    def key(self) -> str:
        """Stable identity for the corpus. Scope-qualified to avoid collisions."""
        return "{}::{}".format(self.scope.split(":")[0], self.name)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _read_json(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _classify_transport(cfg: Dict[str, Any]) -> str:
    explicit = cfg.get("type")
    if explicit in ("stdio", "http", "sse"):
        return explicit
    if cfg.get("url"):
        # sse and http both present as url-bearing; sse is signalled by the field
        return "sse" if "sse" in str(cfg.get("url", "")).lower() else "http"
    return "stdio"


def _resolve_command(command: Optional[str], cwd: Optional[str]) -> Tuple[bool, Optional[str]]:
    """Return (resolvable, reason_if_not)."""
    if not command:
        return False, "no command"
    if os.path.sep in command:
        candidate = command if os.path.isabs(command) else os.path.join(cwd or ".", command)
        if os.path.exists(candidate):
            return True, None
        return False, "command path missing: {}".format(command)
    if shutil.which(command):
        return True, None
    return False, "command not on PATH: {}".format(command)


def _spec_from_cfg(name: str, cfg: Dict[str, Any], scope: str, source: str) -> ServerSpec:
    transport = _classify_transport(cfg)
    env = cfg.get("env") or {}
    spec = ServerSpec(
        name=name,
        scope=scope,
        source=source,
        transport=transport,
        command=cfg.get("command"),
        args=[str(a) for a in (cfg.get("args") or [])],
        # NAMES ONLY. Never the values.
        env_keys=sorted(env.keys()) if isinstance(env, dict) else [],
        cwd=cfg.get("cwd"),
        url=cfg.get("url"),
    )
    if transport != "stdio":
        spec.launchable = False
        spec.skip_reason = "remote transport ({}) - needs live auth, not probeable offline".format(transport)
        return spec
    ok, reason = _resolve_command(spec.command, spec.cwd)
    spec.launchable = ok
    spec.skip_reason = reason
    return spec


def _walk_mcp_blocks(obj: Any, path: str = "") -> Iterable[Tuple[str, Dict[str, Any]]]:
    """Yield (json_path, mcpServers_dict) for every mcpServers block found."""
    if isinstance(obj, dict):
        block = obj.get("mcpServers")
        if isinstance(block, dict):
            yield path or "<root>", block
        for key, value in obj.items():
            if key == "mcpServers":
                continue
            child = "{}.{}".format(path, key) if path else key
            for found in _walk_mcp_blocks(value, child):
                yield found


def _scope_for_json_path(json_path: str) -> str:
    if json_path == "<root>":
        return "user"
    if json_path.startswith("projects."):
        return "project:{}".format(json_path[len("projects."):])
    return "other:{}".format(json_path)


def discover_plugin_servers() -> List[ServerSpec]:
    specs: List[ServerSpec] = []
    installed = _read_json(os.path.join(HOME, ".claude", "plugins", "installed_plugins.json"))
    if not installed:
        return specs
    for plugin_id, entries in (installed.get("plugins") or {}).items():
        for entry in entries if isinstance(entries, list) else [entries]:
            install_path = entry.get("installPath")
            if not install_path:
                continue
            mcp_file = os.path.join(install_path, ".mcp.json")
            data = _read_json(mcp_file)
            if not data:
                continue
            plugin_name = plugin_id.split("@")[0]
            for name, cfg in (data.get("mcpServers") or {}).items():
                if not isinstance(cfg, dict):
                    continue
                cfg = dict(cfg)
                cfg.setdefault("cwd", install_path)
                specs.append(
                    _spec_from_cfg(
                        name=name,
                        cfg=cfg,
                        scope="plugin:{}".format(plugin_name),
                        source=mcp_file,
                    )
                )
    return specs


def discover() -> List[ServerSpec]:
    """Enumerate all configured MCP servers from every known config source."""
    specs: List[ServerSpec] = []
    seen = set()

    file_scopes = [
        (os.path.join(HOME, ".claude.json"), None),
        (os.path.join(HOME, ".claude", "settings.json"), "user"),
        (os.path.join(HOME, ".claude", "settings.local.json"), "user"),
        (os.path.join(HOME, "Library", "Application Support", "Claude", "claude_desktop_config.json"), "desktop"),
        # Project-local configuration, relative to where the command was run.
        # Without these, a repository that SHIPS an MCP config was invisible -
        # which is exactly the case the CI workflow exists for. On a runner
        # there is no home configuration at all, so every scan of every repo
        # found nothing and reported it as an error.
        (os.path.join(os.getcwd(), ".mcp.json"), "project"),
        (os.path.join(os.getcwd(), ".claude", "settings.json"), "project"),
        (os.path.join(os.getcwd(), ".claude", "settings.local.json"), "project"),
    ]

    for path, forced_scope in file_scopes:
        data = _read_json(path)
        if not data:
            continue
        for json_path, block in _walk_mcp_blocks(data):
            scope = forced_scope or _scope_for_json_path(json_path)
            for name, cfg in block.items():
                if not isinstance(cfg, dict):
                    continue
                spec = _spec_from_cfg(name, cfg, scope, path)
                if spec.key in seen:
                    continue
                seen.add(spec.key)
                specs.append(spec)

    for spec in discover_plugin_servers():
        if spec.key in seen:
            continue
        seen.add(spec.key)
        specs.append(spec)

    # Operator-controlled skip list, EMPTY by default.
    #
    # This used to be a hardcoded set containing one named vendor, added after that
    # server opened the operator's browser to an OAuth page during a probe. That was
    # wrong twice over. As engineering it was a name where a behaviour belongs: any
    # other server doing the same thing sailed straight through. And a corpus whose
    # value rests on neutrality cannot ship a hardcoded exclusion for one named
    # company while publishing measurements of its competitors.
    #
    # The behaviour is now measured instead: UI shims record every attempt to open a
    # window, clipboard, or dialog, and `attempts_ui_launch` is a published corpus
    # field. A server that grabs at the operator's UI on connect is a FINDING, not a
    # reason to hide it.
    #
    # This list remains only so an operator can skip a server on their own machine
    # for their own reasons. Nothing ships in it.
    skip_names = set()
    skip_file = os.path.join(HOME, ".airlock-skip")
    try:
        with open(skip_file, "r", encoding="utf-8") as fh:
            skip_names = {
                line.strip() for line in fh
                if line.strip() and not line.strip().startswith("#")
            }
    except OSError:
        pass
    INTERACTIVE_AUTH = skip_names

    # Annotate anything the host already knows needs interactive auth.
    needs_auth = _read_json(os.path.join(HOME, ".claude", "mcp-needs-auth-cache.json")) or {}
    auth_names = set()
    def _collect(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                auth_names.add(k)
                _collect(v)
        elif isinstance(node, list):
            for v in node:
                if isinstance(v, str):
                    auth_names.add(v)
                else:
                    _collect(v)
    _collect(needs_auth)

    for spec in specs:
        bare = spec.name.split(":")[-1]
        if spec.name in INTERACTIVE_AUTH or bare in INTERACTIVE_AUTH:
            spec.launchable = False
            spec.skip_reason = ("requires interactive login - launches an OAuth "
                                "browser flow, must not be auto-probed")
        elif spec.launchable and (spec.name in auth_names or bare in auth_names):
            spec.launchable = False
            spec.skip_reason = "host reports interactive auth required"

    specs.sort(key=lambda s: (0 if s.launchable else 1, s.scope, s.name))
    return specs


def summarize(specs: List[ServerSpec]) -> str:
    launchable = [s for s in specs if s.launchable]
    skipped = [s for s in specs if not s.launchable]
    lines = []
    lines.append("MCP server inventory: {} total, {} launchable, {} skipped".format(
        len(specs), len(launchable), len(skipped)))
    lines.append("")
    lines.append("LAUNCHABLE (probe candidates)")
    for s in launchable:
        cmd = " ".join([s.command or ""] + s.args)
        lines.append("  {:<26} {:<22} {}".format(s.name[:26], s.scope[:22], cmd[:58]))
        if s.env_keys:
            lines.append("  {:<26} {:<22} env: {}".format("", "", ", ".join(s.env_keys)))
    lines.append("")
    lines.append("SKIPPED")
    reasons: Dict[str, int] = {}
    for s in skipped:
        r = (s.skip_reason or "unknown").split(":")[0]
        reasons[r] = reasons.get(r, 0) + 1
    for reason, count in sorted(reasons.items(), key=lambda kv: -kv[1]):
        lines.append("  {:>3}  {}".format(count, reason))
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    found = discover()
    if "--json" in sys.argv:
        print(json.dumps([s.to_dict() for s in found], indent=2))
    else:
        print(summarize(found))
