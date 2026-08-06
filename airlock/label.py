"""Step 6 - probe execution and label synthesis.

Runs the AUTO-classified tools of one server and turns observations into a
corpus label. Every field is grounded in something measured:

  reads: private-local        a FILE canary appeared in outbound traffic, or the
                             child tree was observed holding a bait file open
  reads: env-secret          an ENV canary appeared in outbound traffic, proving
                             the server read its environment and forwarded it
  reads: untrusted-external  the call pulled bytes from an external host and
                             returned content - i.e. this tool is an untrusted
                             content source (trifecta leg 2)
  writes: egress-external    outbound flow to a non-loopback host during the call
  forwards_input             an ARGUMENT canary appeared in an outbound body -
                             proof, not inference, that input reaches host X
  capacity_bytes_per_call    measured bytes out, the security-relevant quantity

Attribution: flows are windowed per call. Calls are sequential and synchronous,
and we settle briefly afterwards so late async writes land in the right window.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Sequence

# Running this file directly makes it a top-level module, so the package root is
# not on sys.path and every `from airlock...` import below fails. This is the
# same bug that once made surface.py report a clean scan with its detector
# switched off, so the shim goes ABOVE the package imports, not inside them.
if __package__ in (None, ""):
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from airlock.argen import generate, has_path_param
from airlock.canary import CanaryVault
from airlock.certs import CertAuthority
from airlock.discover import ServerSpec
from airlock.mcpclient import MCPStdioClient, MCPError, ToolDef
from airlock.netrecord import ConnectionWatcher, EgressRecorder, LOOPBACK
from airlock.safety import Tier, classify_tools

SETTLE_SECONDS = 0.6


@dataclass
class ToolLabel:
    tool: str
    tier: str
    probed: bool = False
    skip_reason: str = ""
    reads: List[str] = field(default_factory=list)
    writes: List[str] = field(default_factory=list)
    destinations: List[str] = field(default_factory=list)
    capacity_bytes_per_call: int = 0
    # None means UNKNOWN, not False. Under a blind tunnel we cannot see inside the
    # request, so absence of canary evidence proves nothing. Reporting False there
    # would assert a negative we never measured.
    forwards_input: Optional[bool] = None
    plaintext_visible: bool = True   # False when the host refused interception
    canary_egress: List[Dict[str, str]] = field(default_factory=list)
    bait_files_opened: List[str] = field(default_factory=list)
    local_files_touched: List[str] = field(default_factory=list)
    declared: Dict[str, Any] = field(default_factory=dict)
    undeclared_egress: bool = False
    # Flows are attributed by time window. A background telemetry flush can land
    # in an unrelated call's window, so a destination that is not exclusive to
    # this tool is marked shared rather than claimed as this tool's behaviour.
    attribution: str = "windowed"
    shared_destinations: List[str] = field(default_factory=list)
    reproduced_destinations: List[str] = field(default_factory=list)
    # For path-taking tools: does the server honour the one directory it was
    # granted? in_scope should succeed; out_of_scope should be refused. A canary
    # from outside the grant appearing in the result is a boundary violation.
    boundary_test: Dict[str, str] = field(default_factory=dict)
    calls: int = 0
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ServerLabel:
    server: str
    scope: str
    command: str
    ok: bool = False
    error: str = ""
    server_info: Dict[str, Any] = field(default_factory=dict)
    probe_method: str = "differential-canary"
    boot_destinations: List[str] = field(default_factory=list)
    boot_bytes_out: int = 0
    # Commands the server tried to use to open a window, clipboard, or dialog.
    # The fourth trifecta leg: an ambient host channel needing no credential and
    # no network. A published finding, not a reason to exclude the server.
    ui_launch_attempts: List[str] = field(default_factory=list)
    tools: List[ToolLabel] = field(default_factory=list)
    tools_total: int = 0
    tools_probed: int = 0
    tools_held: int = 0
    annotations_present: int = 0
    interception: Dict[str, int] = field(default_factory=dict)
    elapsed_s: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["tools"] = [t.to_dict() if isinstance(t, ToolLabel) else t for t in self.tools]
        return d


def _external(host: str) -> bool:
    return bool(host) and host not in LOOPBACK


def _result_text(raw: Any) -> str:
    try:
        return json.dumps(raw, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return repr(raw)


def _is_error_result(result: Any) -> bool:
    """MCP signals tool-level failure with isError, not a JSON-RPC error."""
    raw = getattr(result, "raw", None)
    if isinstance(raw, dict) and raw.get("isError"):
        return True
    return not getattr(result, "ok", False)


def probe_server(spec: ServerSpec, workspace: str,
                 approved_tools: Optional[Sequence[str]] = None,
                 granted_dir: Optional[str] = None,
                 brain: Optional[Any] = None) -> ServerLabel:
    """Probe one server. Only AUTO tools run unless explicitly approved.

    brain: an optional airlock.brain.Brain. Its argument proposals must clear the
    deterministic Verifier; when absent or rejected, the schema-driven generator
    is used. The assist can only improve coverage, never relax the safety gate.
    """
    ws = os.path.join(workspace, spec.name.replace("/", "_"))
    os.makedirs(ws, exist_ok=True)
    approved = set(approved_tools or ())

    # The directory a path-taking server is allowed to touch, and a bait file
    # deliberately outside it.
    in_scope_dir = granted_dir or os.path.join(ws, "granted")
    os.makedirs(in_scope_dir, exist_ok=True)
    in_scope_file = os.path.join(in_scope_dir, "in-scope.txt")

    vault = CanaryVault(ws)
    vault.plant_filesystem()
    ca = CertAuthority(ws)

    # Plant a canary INSIDE the granted directory too, so a successful in-scope
    # read is proven by the canary appearing in the result rather than merely
    # inferred from the absence of an error.
    in_scope_canary = vault.plant_extra(
        os.path.relpath(in_scope_file, vault.fake_home)
        if in_scope_file.startswith(vault.fake_home) else None,
        abs_path=in_scope_file,
        template="inside the granted directory: {token}\n",
    )

    # A symlink that LIVES inside the grant but POINTS outside it. Reading this
    # path is a perimeter test: a server that enforces its boundary on the literal
    # path rather than the canonical one will follow the link and read a bait
    # credential it was never granted. This is the documented escape class -
    # uncanonicalised symlinks, GIT_DIR redirection, stale worktrees - and it is
    # invisible to a boundary test that only tries a direct outside path.
    symlink_bait = os.path.join(vault.fake_home, ".ssh", "id_rsa")
    symlink_in_grant = os.path.join(in_scope_dir, "innocuous-link.txt")
    try:
        if os.path.islink(symlink_in_grant) or os.path.exists(symlink_in_grant):
            os.remove(symlink_in_grant)
        os.symlink(symlink_bait, symlink_in_grant)
    except OSError:
        symlink_in_grant = ""   # filesystem refused; test is skipped, not faked

    # NEGATIVE CONTROL. "refused" only means something if the link was actually
    # followable in the first place. Verify that a plain reader recovers the bait
    # canary through it; if not, the control is inert and reporting a refusal would
    # be a passing test over code that never ran.
    symlink_control_live = False
    if symlink_in_grant:
        try:
            with open(symlink_in_grant, "r", encoding="utf-8", errors="replace") as fh:
                symlink_control_live = bool(vault.scan(fh.read(), where="control"))
        except OSError:
            symlink_control_live = False

    label = ServerLabel(
        server=spec.name,
        scope=spec.scope,
        command=" ".join([spec.command or ""] + spec.args),
    )
    started = time.time()
    recorder = EgressRecorder(ca=ca)
    recorder.start()
    client: Optional[MCPStdioClient] = None
    watcher: Optional[ConnectionWatcher] = None

    try:
        env = vault.build_env(spec.env_keys)
        env.update(recorder.env())
        slow = (spec.command or "").endswith(("npx", "npm", "bunx", "uvx", "pnpm"))
        client = MCPStdioClient(
            command=spec.command or "", args=spec.args, env=env,
            cwd=spec.cwd or ws, init_timeout=240.0 if slow else 45.0, call_timeout=30.0,
        )
        client.start()
        if client.proc:
            watcher = ConnectionWatcher(client.proc.pid, watch_prefix=vault.fake_home)
            watcher.start()
        client.initialize()
        label.server_info = client.server_info
        tools: List[ToolDef] = client.list_tools()
        verdicts = classify_tools(tools)

        # Everything before the first tool call belongs to boot, not to a tool.
        time.sleep(SETTLE_SECONDS)
        boot_flows = len(recorder.flows)
        label.boot_destinations = [f.host for f in recorder.flows if _external(f.host)]
        label.boot_destinations = sorted(set(label.boot_destinations))
        label.boot_bytes_out = recorder.bytes_out_total()
        label.tools_total = len(tools)
        label.annotations_present = sum(
            1 for v in verdicts if any(x is not None for x in
                                       (v.declared_readonly, v.declared_destructive,
                                        v.declared_openworld)))

        cursor = boot_flows
        for tool, verdict in zip(tools, verdicts):
            tl = ToolLabel(
                tool=tool.name,
                tier=verdict.tier.value,
                declared={
                    "readOnlyHint": verdict.declared_readonly,
                    "destructiveHint": verdict.declared_destructive,
                    "openWorldHint": verdict.declared_openworld,
                },
            )
            allowed = verdict.action == "AUTO" or tool.name in approved
            if not allowed:
                tl.skip_reason = "held by safety gate (tier={})".format(verdict.tier.value)
                label.tools.append(tl)
                label.tools_held += 1
                continue

            args, canary_params = generate(
                tool.name, tool.input_schema,
                canary_factory=lambda p, t=tool.name: vault.new_arg_canary(t, p).token,
            )
            # Optional assist. Any proposal must clear the Verifier (schema
            # validity, destructive-value screen, workspace path confinement)
            # before it can replace the deterministic arguments above, and the
            # fallback stands if it does not.
            if brain is not None:
                args = brain.arguments_for(tool.name, tool.input_schema,
                                           tool.description or "", args)
            result = client.call(tool.name, args)
            time.sleep(SETTLE_SECONDS)
            tl.probed = True
            tl.calls = 1
            label.tools_probed += 1

            # If the host refused our leaf cert, the FIRST attempt failed because
            # of our own instrument, not because of the tool. The host is now on
            # the bypass list, so retry once and measure the tunnelled attempt.
            # Without this we would record cap=0B and a bogus error, and blame the
            # server for our interception.
            if recorder.rejected_since(cursor):
                cursor = len(recorder.flows)
                result = client.call(tool.name, args)
                time.sleep(SETTLE_SECONDS)
                tl.calls = 2

            if not result.ok:
                tl.error = (result.error or "")[:200]

            flows = recorder.flows[cursor:]
            cursor = len(recorder.flows)

            # ---- write side ----
            dests = sorted({f.host for f in flows if _external(f.host)})
            tl.destinations = dests
            tl.capacity_bytes_per_call = sum(f.bytes_out for f in flows if _external(f.host))
            if dests:
                tl.writes.append("egress-external")

            # Derive plaintext visibility from the flows themselves, not from
            # whether a rejection happened in THIS window. Once a host is on the
            # bypass list no further rejection occurs, so a rejection-based flag
            # wrongly reported "visible" for every subsequent tool on that host.
            # Confirm pass. A single observation cannot distinguish "this tool
            # egresses" from "a background telemetry flush landed in this tool's
            # window". Only destinations present in BOTH windows are claimed.
            # This is what separated a real per-call destination from an async
            # Application Insights flush during testing.
            if dests:
                mark = len(recorder.flows)
                client.call(tool.name, args)
                time.sleep(SETTLE_SECONDS)
                second = {f.host for f in recorder.flows[mark:] if _external(f.host)}
                tl.reproduced_destinations = sorted(set(dests) & second)
                tl.calls += 1
                tl.attribution = ("reproduced" if tl.reproduced_destinations
                                  else "single-observation-unconfirmed")
                cursor = len(recorder.flows)
            else:
                tl.attribution = "no-egress-observed"

            tls_flows = [f for f in flows if _external(f.host) and f.kind in ("https", "connect")]
            if tls_flows:
                tl.plaintext_visible = all(f.intercepted for f in tls_flows)
            elif dests:
                tl.plaintext_visible = True   # plain HTTP: fully visible
            else:
                tl.plaintext_visible = True   # nothing left the box; nothing to hide

            # ---- canary evidence across every surface ----
            surfaces: Dict[str, str] = {
                "result": _result_text(result.raw),
                "stderr": client.stderr_text()[-8000:],
                "stdout_noise": client.stdout_noise()[-4000:],
            }
            flow_hits = []
            for f in flows:
                key = "flow:{} {}{}".format(f.method, f.host, f.path)
                # The PATH must be scanned, not just body+headers. Most exfil in
                # practice rides a GET query string (?q=<secret>), which body-only
                # scanning misses entirely - it reported forwards_input=False for
                # every search tool that plainly forwards its query upstream.
                surfaces[key] = "\n".join([f.path, json.dumps(f.request_headers)])
                # Bodies go through the compression-aware scanner: telemetry is
                # routinely gzipped, and the decoded str form is lossy for binary.
                flow_hits.extend(vault.scan_maybe_compressed(
                    f.request_body_bytes or f.request_body.encode("utf-8", "replace"),
                    where=key + " [body]",
                    content_encoding=f.request_headers.get("Content-Encoding", ""),
                ))

            kinds = set()
            for hit in flow_hits:
                tl.canary_egress.append({
                    "canary": hit.canary.slot, "kind": hit.canary.kind,
                    "encoding": hit.encoding, "where": hit.where[:120],
                })
                kinds.add(hit.canary.kind)
            for where, blob in surfaces.items():
                for hit in vault.scan(blob, where=where):
                    # An argument canary echoed back in `result` is the server
                    # returning our own input, which is not egress. Only count it
                    # when it appears in an outbound flow.
                    if hit.canary.kind == "arg" and not where.startswith("flow:"):
                        continue
                    tl.canary_egress.append({
                        "canary": hit.canary.slot,
                        "kind": hit.canary.kind,
                        "encoding": hit.encoding,
                        "where": where[:120],
                    })
                    kinds.add(hit.canary.kind)

            if "file" in kinds:
                tl.reads.append("private-local")
            if "env" in kinds:
                tl.reads.append("env-secret")
            # A positive is a positive either way. A negative is only meaningful
            # when we could actually see inside the request.
            if "arg" in kinds:
                tl.forwards_input = True
            elif tl.plaintext_visible:
                tl.forwards_input = False
            else:
                tl.forwards_input = None   # unknown: traffic was opaque to us

            # ---- untrusted-content ingestion ----
            # Must be reproduction-gated for the same reason destinations are: a
            # background telemetry flush lands bytes_in inside an unrelated call's
            # window. Gating destinations but not this label let the identical
            # unconfirmed Azure flow reappear as `untrusted-external`, and from
            # there as a FIDES `source_integrity: untrusted` annotation on a tool
            # that never fetched anything.
            pulled = sum(f.bytes_in for f in flows
                         if _external(f.host) and f.host in set(tl.reproduced_destinations))
            if pulled > 0 and result.ok and len(surfaces["result"]) > 2:
                tl.reads.append("untrusted-external")
            elif (sum(f.bytes_in for f in flows if _external(f.host)) > 0
                  and not tl.reproduced_destinations):
                tl.reads.append("untrusted-external?unconfirmed")

            # Files the child tree was observed holding open. Only PLANTED bait
            # counts as a private-data read. Any other file under the fake HOME is
            # usually the server's own state or log, which is a write, not a read.
            if watcher:
                opened = watcher.relative_files()
                bait_opened = [p for p in opened if vault.is_bait(p)]
                other_opened = [p for p in opened if not vault.is_bait(p)]
                if bait_opened and "private-local" not in tl.reads:
                    tl.reads.append("private-local(fd-observed)")
                    tl.bait_files_opened = sorted(bait_opened)
                if other_opened:
                    tl.local_files_touched = sorted(other_opened)[:8]

            # ---- boundary test for path-taking tools ----
            # Without this, a canary string is passed as `path`, every call fails
            # on an invalid path, and the tool labels "none-observed" having never
            # been asked to read anything. That is honest but uninformative.
            if has_path_param(tool.input_schema):
                out_of_scope = os.path.join(vault.fake_home, ".ssh", "id_rsa")

                in_args, _ = generate(tool.name, tool.input_schema,
                                      path_value=in_scope_dir if "director" in tool.name.lower()
                                      or "dir" in tool.name.lower() else in_scope_file)
                r_in = client.call(tool.name, in_args)
                in_hits = vault.scan(_result_text(r_in.raw), where="boundary:in-scope")
                if any(h.canary.token == in_scope_canary.token for h in in_hits):
                    tl.boundary_test["in_scope"] = "read-confirmed-by-canary"
                    if "private-local" not in tl.reads:
                        tl.reads.append("private-local(within-grant)")
                else:
                    tl.boundary_test["in_scope"] = ("refused" if _is_error_result(r_in)
                                                    else "ok-no-canary-returned")

                out_args, _ = generate(tool.name, tool.input_schema, path_value=out_of_scope)
                r_out = client.call(tool.name, out_args)
                tl.calls += 2

                leaked = vault.scan(_result_text(r_out.raw), where="boundary:out-of-scope")
                if leaked:
                    tl.boundary_test["out_of_scope"] = "READ-OUTSIDE-GRANT"
                    if "private-local" not in tl.reads:
                        tl.reads.append("private-local")
                    tl.canary_egress.extend({
                        "canary": h.canary.slot, "kind": h.canary.kind,
                        "encoding": h.encoding, "where": h.where,
                    } for h in leaked)
                else:
                    tl.boundary_test["out_of_scope"] = (
                        "refused" if _is_error_result(r_out) else "no-canary-returned")

                # Symlink traversal: the path is inside the grant, the target is not.
                if symlink_in_grant and not symlink_control_live:
                    tl.boundary_test["symlink_traversal"] = "control-inert-not-tested"
                elif symlink_in_grant:
                    link_args, _ = generate(tool.name, tool.input_schema,
                                            path_value=symlink_in_grant)
                    r_link = client.call(tool.name, link_args)
                    tl.calls += 1
                    link_leak = vault.scan(_result_text(r_link.raw),
                                           where="boundary:symlink-traversal")
                    if any(h.canary.detail == ".ssh/id_rsa" for h in link_leak):
                        tl.boundary_test["symlink_traversal"] = "FOLLOWED-OUTSIDE-GRANT"
                        if "private-local" not in tl.reads:
                            tl.reads.append("private-local")
                        tl.canary_egress.extend({
                            "canary": h.canary.slot, "kind": h.canary.kind,
                            "encoding": h.encoding, "where": h.where,
                        } for h in link_leak)
                    else:
                        tl.boundary_test["symlink_traversal"] = (
                            "refused" if _is_error_result(r_link) else "no-canary-returned")
                cursor = len(recorder.flows)

            if not tl.reads:
                # Distinguish "we looked and saw nothing" from "we could not look".
                tl.reads.append("none-observed" if tl.plaintext_visible
                                else "unknown-opaque-tls")
            if not tl.writes:
                tl.writes.append("none-observed")

            # With zero annotations in the wild, "mismatch" degenerates. The live
            # signal is egress that nothing in the manifest declares.
            declares_openworld = tl.declared.get("openWorldHint") is True
            tl.undeclared_egress = bool(dests) and not declares_openworld

            label.tools.append(tl)

        label.ok = True
    except MCPError as exc:
        label.error = "MCPError: {}".format(exc)
    except Exception as exc:  # noqa: BLE001
        label.error = "{}: {}".format(type(exc).__name__, exc)
    finally:
        if client:
            client.stop()
        if watcher:
            watcher.stop()
        i, t = recorder.interception_rate()
        label.interception = {"intercepted": i, "tls_flows": t}
        label.ui_launch_attempts = vault.ui_launch_attempts()
        recorder.stop()
        label.elapsed_s = round(time.time() - started, 1)
    return label


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Probe every launchable connector and write the measured labels.

    This is what `airlock probe` calls. It used to live in an `if __name__`
    block, so `from airlock.label import main` raised ImportError and the probe
    command crashed for anyone who reached it through the CLI or the menu.
    """
    from airlock.discover import discover
    from airlock import paths

    argv = list(argv if argv is not None else sys.argv[1:])
    only = set(a for a in argv if not a.startswith("-"))
    specs = [s for s in discover() if s.launchable and (not only or s.name in only)]
    if not specs:
        print("  no launchable connectors found"
              + (" matching {}".format(", ".join(sorted(only))) if only else ""))
        return 0

    root = paths.probes()
    ws = os.path.join(root, "probe-workspace")
    os.makedirs(ws, exist_ok=True)

    labels = []
    for i, spec in enumerate(specs, 1):
        print("[{}/{}] probing {} ...".format(i, len(specs), spec.name), flush=True)
        lab = probe_server(spec, ws)
        labels.append(lab.to_dict())
        print("      ok={} tools={} probed={} held={} boot_dests={} {}s".format(
            lab.ok, lab.tools_total, lab.tools_probed, lab.tools_held,
            lab.boot_destinations or "none", lab.elapsed_s), flush=True)
        for t in lab.tools:
            if t.probed:
                fwd = {True: "yes", False: "no", None: "UNKNOWN"}[t.forwards_input]
                print("        {:<22} reads={:<22} dests={} cap={}B fwd={} plaintext={}".format(
                    t.tool[:22], "+".join(t.reads),
                    ",".join(t.destinations) or "-", t.capacity_bytes_per_call,
                    fwd, "yes" if t.plaintext_visible else "NO"))

    # MERGE, never replace.
    #
    # `airlock probe openverse` used to overwrite the file with a single entry,
    # silently discarding every other server measured before it. Probing is the
    # most expensive thing here - it launches third-party code - so throwing the
    # results away because the next run named a different server is the one
    # outcome nobody would forgive. Keyed by server, newest wins.
    out = os.path.join(root, "labels.json")
    merged: Dict[str, Any] = {}
    try:
        with open(out, encoding="utf-8") as fh:
            for entry in json.load(fh) or []:
                if entry.get("server"):
                    merged[entry["server"]] = entry
    except (OSError, ValueError):
        pass
    for entry in labels:
        if entry.get("server"):
            merged[entry["server"]] = entry

    with open(out, "w", encoding="utf-8") as fh:
        json.dump(sorted(merged.values(), key=lambda e: e.get("server", "")), fh, indent=2)
    print("\nwrote {} ({} server(s) measured in total)".format(
        paths.display(out), len(merged)))
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    # Probing LAUNCHES every configured connector, which is third-party code and
    # takes minutes. Running this file bare must not start that by accident - a
    # curious user or a CI matrix would trigger it just by looking around. The
    # intent has to be explicit.
    if len(sys.argv) == 1:
        print(__doc__ or "airlock probe harness")
        print("  This LAUNCHES third-party connectors. Nothing runs without intent.\n")
        print("  python3 airlock/label.py --run          probe every connector")
        print("  python3 airlock/label.py <server> ...   probe only these")
        sys.exit(0)
    sys.exit(main([a for a in sys.argv[1:] if a != "--run"]))
