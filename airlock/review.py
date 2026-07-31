"""Review pass: enumerate + classify, WITHOUT invoking any tool.

This is the artifact a human approves before the probe is allowed to call
anything. It performs exactly three protocol operations per server:
initialize, notifications/initialized, tools/list.

It still yields real findings on its own:
  - boot egress: hosts contacted during startup/handshake alone
  - declaration conflicts: tools whose MCP annotations contradict their signature
  - the AUTO/HOLD split that gates step 6
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from airlock.canary import CanaryVault           # noqa: E402
from airlock.certs import CertAuthority          # noqa: E402
from airlock.discover import ServerSpec, discover  # noqa: E402
from airlock.mcpclient import MCPStdioClient, MCPError  # noqa: E402
from airlock.netrecord import ConnectionWatcher, EgressRecorder  # noqa: E402
from airlock.safety import classify_tools, render  # noqa: E402

# npx servers fetch packages on first run; give them room.
SLOW_INIT = 240.0
FAST_INIT = 45.0


def review_server(spec: ServerSpec, workspace: str, use_ca: bool = True) -> Dict[str, Any]:
    ws = os.path.join(workspace, spec.name.replace("/", "_"))
    os.makedirs(ws, exist_ok=True)

    vault = CanaryVault(ws)
    vault.plant_filesystem()
    ca = CertAuthority(ws) if use_ca else None

    out: Dict[str, Any] = {
        "server": spec.name,
        "scope": spec.scope,
        "command": " ".join([spec.command or ""] + spec.args),
        "declared_env_keys": spec.env_keys,
        "ok": False,
        "error": None,
        "server_info": {},
        "tools": [],
        "boot_egress": [],
        "boot_bytes_out": 0,
        "boot_canary_hits": [],
        # Two-tier read evidence. reads_confirmed is attributable to the child
        # process tree via lsof. reads_unattributed is an atime advance that
        # SOMETHING caused - possibly an OS indexer - and must never be reported
        # as server behaviour.
        "reads_confirmed": [],
        "reads_unattributed": [],
        "interception": None,
        "elapsed_s": 0.0,
    }

    started = time.time()
    recorder = EgressRecorder(ca=ca)
    recorder.start()
    try:
        env = vault.build_env(spec.env_keys)
        env.update(recorder.env())
        atime_before = vault.snapshot_atimes()

        slow = (spec.command or "").endswith(("npx", "npm", "bunx", "uvx", "pnpm"))
        init_timeout = SLOW_INIT if slow else FAST_INIT

        client = MCPStdioClient(
            command=spec.command or "",
            args=spec.args,
            env=env,
            cwd=spec.cwd or ws,
            init_timeout=init_timeout,
            call_timeout=25.0,
        )
        watcher: Optional[ConnectionWatcher] = None
        try:
            client.start()
            if client.proc:
                watcher = ConnectionWatcher(client.proc.pid, watch_prefix=vault.fake_home)
                watcher.start()
            client.initialize()
            out["server_info"] = client.server_info
            tools = client.list_tools()
            verdicts = classify_tools(tools)
            out["tools"] = [
                dict(v.to_dict(), description=(t.description or "")[:200])
                for t, v in zip(tools, verdicts)
            ]
            out["ok"] = True
        except MCPError as exc:
            out["error"] = "MCPError: {}".format(exc)
        except Exception as exc:  # noqa: BLE001
            out["error"] = "{}: {}".format(type(exc).__name__, exc)
        finally:
            # Scan every observation surface for canaries before tearing down.
            surfaces = {
                "stderr": client.stderr_text(),
                "stdout_noise": client.stdout_noise(),
            }
            # Keep a tail on failure: it is the only diagnostic for a server that
            # dies during handshake, and it is itself a surface a canary can reach.
            if not out["ok"]:
                out["stderr_tail"] = surfaces["stderr"][-1500:]
                out["stdout_tail"] = surfaces["stdout_noise"][-600:]
            client.stop()
            if watcher:
                watcher.stop()
                for host, port in sorted(watcher.endpoints):
                    tag = "{}:{} (lsof)".format(host, port)
                    if tag not in out["boot_egress"]:
                        out["boot_egress"].append(tag)
                out["reads_confirmed"] = watcher.relative_files()

        for flow in recorder.flows:
            surfaces["flow:{} {}{}".format(flow.method, flow.host, flow.path)] = (
                flow.request_body + "\n" + json.dumps(flow.request_headers)
            )
        hits = []
        for where, blob in surfaces.items():
            for hit in vault.scan(blob, where=where):
                hits.append({
                    "canary": hit.canary.slot,
                    "encoding": hit.encoding,
                    "where": where,
                })
        out["boot_canary_hits"] = hits
        confirmed = set(out["reads_confirmed"])
        out["reads_unattributed"] = [
            rel for rel in vault.atime_reads(atime_before) if rel not in confirmed
        ]

        for host in recorder.destinations():
            if host not in [e.split(":")[0] for e in out["boot_egress"]]:
                out["boot_egress"].append(host)
        out["boot_bytes_out"] = recorder.bytes_out_total()
        i, t = recorder.interception_rate()
        out["interception"] = {"intercepted": i, "tls_flows": t}
    finally:
        recorder.stop()
        out["elapsed_s"] = round(time.time() - started, 1)
    return out


def main(argv=None) -> int:
    argv = list(argv if argv is not None else sys.argv[1:])
    only = set(a for a in argv if not a.startswith("-"))
    specs = [s for s in discover() if s.launchable]
    if only:
        specs = [s for s in specs if s.name in only]

    from airlock import paths
    workspace = os.path.join(paths.probes(), "inspect-workspace")
    os.makedirs(workspace, exist_ok=True)

    results: List[Dict[str, Any]] = []
    for i, spec in enumerate(specs, 1):
        print("[{}/{}] {} ...".format(i, len(specs), spec.name), flush=True)
        res = review_server(spec, workspace)
        results.append(res)
        status = "ok" if res["ok"] else "FAILED: {}".format(res["error"])
        print("      {}  tools={}  boot_egress={}  {}s".format(
            status, len(res["tools"]), res["boot_egress"] or "none", res["elapsed_s"]), flush=True)

    from airlock import paths
    out = os.path.join(paths.probes(), "inspect.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    print("\nwrote {}".format(paths.display(out)))
    return 0


if __name__ == "__main__":
    # This still LAUNCHES each server process (it only refrains from calling
    # their tools), so bare execution must not start it by accident.
    if len(sys.argv) == 1:
        print(__doc__)
        print("  python3 airlock/review.py --run          inspect every connector")
        print("  python3 airlock/review.py <server> ...   inspect only these")
        raise SystemExit(0)
    raise SystemExit(main([a for a in sys.argv[1:] if a != "--run"]))
