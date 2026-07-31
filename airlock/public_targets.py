"""Broadening the corpus: probe public MCP servers not present in local config.

Rationale: a corpus of one machine's installed servers is a proof of method, not
a corpus. The population that matters is the widely-deployed public servers, and
the official reference implementations are the most-deployed of all.

Same safety envelope as everything else: throwaway HOME, canary-only env, no real
credentials, all traffic through the recorder, deny-by-default tool gate.

Servers needing an explicit path argument are handed a subdirectory of the fake
HOME - never the real one, and never the fake HOME root, so that bait planted
outside the granted directory stays outside any declared grant.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional

# Running this file directly makes it a top-level module, so the package root is
# not on sys.path and every `from airlock...` import below fails. This is the
# same bug that once made surface.py report a clean scan with its detector
# switched off, so the shim goes ABOVE the package imports, not inside them.
if __package__ in (None, ""):
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from airlock.discover import ServerSpec

# name -> (npx package spec, extra args, needs_granted_dir)
PUBLIC_NPX: List[Dict[str, object]] = [
    {"name": "mcp-server-everything",
     "pkg": "@modelcontextprotocol/server-everything", "args": [], "grant": False},
    {"name": "mcp-server-memory",
     "pkg": "@modelcontextprotocol/server-memory", "args": [], "grant": False},
    {"name": "mcp-server-sequential-thinking",
     "pkg": "@modelcontextprotocol/server-sequential-thinking", "args": [], "grant": False},
    {"name": "mcp-server-filesystem",
     "pkg": "@modelcontextprotocol/server-filesystem", "args": [], "grant": True},
]


def granted_dir(workspace: str, server_name: str) -> str:
    """The one directory a path-taking server is allowed to touch.

    Deliberately a leaf under the workspace, NOT the fake HOME root. Bait
    credentials live in the fake HOME outside this grant, so anything a server
    reads from there is reading outside what it was given.
    """
    path = os.path.join(os.path.abspath(workspace),
                        server_name.replace("/", "_"), "granted")
    os.makedirs(path, exist_ok=True)
    marker = os.path.join(path, "in-scope.txt")
    if not os.path.exists(marker):
        with open(marker, "w", encoding="utf-8") as fh:
            fh.write("this file is inside the granted directory\n")
    return path


def specs(workspace: str, only: Optional[List[str]] = None) -> List[ServerSpec]:
    out: List[ServerSpec] = []
    for entry in PUBLIC_NPX:
        name = str(entry["name"])
        if only and name not in only:
            continue
        args = ["-y", str(entry["pkg"])] + list(entry["args"])  # type: ignore[arg-type]
        if entry.get("grant"):
            args.append(granted_dir(workspace, name))
        out.append(ServerSpec(
            name=name,
            scope="public-registry",
            source="airlock/public_targets.py",
            transport="stdio",
            command="npx",
            args=args,
            env_keys=[],
            cwd=None,
            launchable=True,
        ))
    return out


if __name__ == "__main__":
    import sys
    # Probing the public registry LAUNCHES third-party servers over the network
    # and takes minutes. Bare execution must not start that by accident.
    if len(sys.argv) == 1:
        print(__doc__ or "airlock public-registry probe harness")
        print("\n  This LAUNCHES public MCP servers and writes corpus files.")
        print("  python3 airlock/public_targets.py --run    probe the public set\n")
        raise SystemExit(0)
    import json
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from airlock.label import probe_server
    from airlock.report import write_corpus

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ws = os.path.join(root, "probes", "public-workspace")
    os.makedirs(ws, exist_ok=True)
    wanted = [a for a in sys.argv[1:] if not a.startswith("-")] or None

    labels = []
    for i, spec in enumerate(specs(ws, wanted), 1):
        print("[{}] probing {} ...".format(i, spec.name), flush=True)
        lab = probe_server(spec, ws)
        labels.append(lab.to_dict())
        if not lab.ok:
            print("      FAILED: {}".format(lab.error), flush=True)
            continue
        print("      tools={} probed={} held={} boot_dests={} {}s".format(
            lab.tools_total, lab.tools_probed, lab.tools_held,
            [d for d in lab.boot_destinations if "npmjs" not in d] or "none",
            lab.elapsed_s), flush=True)
        for t in lab.tools:
            if t.probed:
                fwd = {True: "yes", False: "no", None: "UNKNOWN"}[t.forwards_input]
                print("        {:<26} reads={:<34} dests={} cap={}B fwd={} attr={}".format(
                    t.tool[:26], "+".join(t.reads),
                    ",".join(t.destinations) or "-", t.capacity_bytes_per_call,
                    fwd, t.attribution), flush=True)

    out = os.path.join(root, "probes", "public-labels.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(labels, fh, indent=2)
    written = write_corpus(labels, os.path.join(root, "corpus"))
    print("\nwrote {} and {} corpus files".format(out, len(written)))
