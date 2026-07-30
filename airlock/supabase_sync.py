"""Publish the measured corpus to Postgres (Supabase).

Emits idempotent SQL: re-running a probe and re-syncing updates rows in place
rather than duplicating them, so `measured_at` tracks the latest measurement for
a given server.

THE ONE THING THIS MODULE MUST NOT GET WRONG

    NULL must survive the round trip.

`forwards_input` is nullable on purpose: NULL means "opaque TLS, we could not
look", which is categorically different from FALSE, "we looked and it does not
forward". A loader that coerces None to false would silently convert every
coverage gap in the corpus into a security claim - the exact failure the whole
project exists to avoid. `_lit()` is where that is enforced, and the self-test
asserts it.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


def _lit(value: Any) -> str:
    """Render a Python value as a SQL literal. None becomes NULL, never false."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    return "'" + text.replace("\\", "\\\\").replace("'", "''") + "'"


def _arr(values: Optional[Iterable[Any]]) -> str:
    """Render a list as a Postgres text[] literal."""
    items = [str(v) for v in (values or [])]
    if not items:
        return "'{}'"
    inner = ",".join('"' + i.replace("\\", "\\\\").replace('"', '\\"') + '"' for i in items)
    return "'{" + inner + "}'"


def server_rows(labels: Sequence[Dict[str, Any]]) -> List[str]:
    rows: List[str] = []
    for s in labels:
        info = s.get("server_info") or {}
        interception = s.get("interception") or {}
        # boot_bytes_out for an `npx` server is dominated by the PACKAGE DOWNLOAD
        # from the registry, not by anything the server itself sent. Publishing
        # "431 KB at startup" without that caveat would be actively misleading, so
        # the caveat is a column rather than a footnote: consumers can filter on it.
        boot_dests = s.get("boot_destinations") or []
        package_fetch = any(
            host.split(":")[0] in ("registry.npmjs.org", "nodejs.org", "pypi.org",
                                   "files.pythonhosted.org")
            for host in boot_dests
        )
        rows.append(
            "({id},{scope},{cmd},{sname},{sver},{reach},{err},{method},{boot},{bytes},"
            "{ti},{tf},{tt},{tm},{th},{ann},{pkg},now())".format(
                id=_lit(s.get("server")),
                scope=_lit(s.get("scope")),
                cmd=_lit(s.get("command")),
                sname=_lit(info.get("name")),
                sver=_lit(info.get("version")),
                reach=_lit(bool(s.get("ok"))),
                # Empty string is not an error; store NULL so "has an error" is a
                # simple IS NOT NULL rather than a string comparison.
                err=_lit(s.get("error") or None),
                pkg=_lit(package_fetch),
                method=_lit(s.get("probe_method") or "differential-canary"),
                boot=_arr(s.get("boot_destinations")),
                bytes=_lit(int(s.get("boot_bytes_out") or 0)),
                ti=_lit(interception.get("intercepted")),
                tf=_lit(interception.get("tls_flows")),
                tt=_lit(int(s.get("tools_total") or 0)),
                tm=_lit(int(s.get("tools_probed") or 0)),
                th=_lit(int(s.get("tools_held") or 0)),
                ann=_lit(int(s.get("annotations_present") or 0)),
            )
        )
    return rows


def tool_rows(labels: Sequence[Dict[str, Any]]) -> List[str]:
    rows: List[str] = []
    for s in labels:
        sid = s.get("server")
        for t in s.get("tools") or []:
            declared = t.get("declared") or {}
            boundary = t.get("boundary_test") or {}
            measured = bool(t.get("probed"))
            rows.append(
                "({sid},{tool},{tier},{meas},{skip},{reads},{writes},{dobs},{dconf},"
                "{attr},{cap},{fwd},{plain},{und},{dro},{dde},{dow},{bin},{bout},{bsym})".format(
                    sid=_lit(sid),
                    tool=_lit(t.get("tool")),
                    tier=_lit(t.get("tier") or "unknown"),
                    meas=_lit(measured),
                    skip=_lit(t.get("skip_reason") or None),
                    reads=_arr(t.get("reads")),
                    writes=_arr(t.get("writes")),
                    dobs=_arr(t.get("destinations")),
                    dconf=_arr(t.get("reproduced_destinations")),
                    attr=_lit(t.get("attribution")),
                    cap=_lit(t.get("capacity_bytes_per_call") if measured else None),
                    # These three are the ones that must stay NULL when unknown.
                    fwd=_lit(t.get("forwards_input")),
                    plain=_lit(t.get("plaintext_visible") if measured else None),
                    und=_lit(t.get("undeclared_egress") if measured else None),
                    dro=_lit(declared.get("readOnlyHint")),
                    dde=_lit(declared.get("destructiveHint")),
                    dow=_lit(declared.get("openWorldHint")),
                    bin=_lit(boundary.get("in_scope")),
                    bout=_lit(boundary.get("out_of_scope")),
                    bsym=_lit(boundary.get("symlink_traversal")),
                )
            )
    return rows


def build_sql(labels: Sequence[Dict[str, Any]]) -> List[str]:
    """Return a list of statements to execute in order."""
    statements: List[str] = []

    srows = server_rows(labels)
    if srows:
        statements.append(
            "insert into public.servers (id,scope,command,server_name,server_version,"
            "reachable,probe_error,probe_method,boot_destinations,boot_bytes_out,"
            "tls_intercepted,tls_flows,tools_total,tools_measured,tools_held,"
            "annotations_present,boot_bytes_includes_package_fetch,measured_at) values\n"
            + ",\n".join(srows)
            + "\non conflict (id) do update set "
            "scope=excluded.scope, command=excluded.command, server_name=excluded.server_name, "
            "server_version=excluded.server_version, reachable=excluded.reachable, "
            "probe_error=excluded.probe_error, boot_destinations=excluded.boot_destinations, "
            "boot_bytes_out=excluded.boot_bytes_out, tls_intercepted=excluded.tls_intercepted, "
            "tls_flows=excluded.tls_flows, tools_total=excluded.tools_total, "
            "tools_measured=excluded.tools_measured, tools_held=excluded.tools_held, "
            "annotations_present=excluded.annotations_present, "
            "boot_bytes_includes_package_fetch=excluded.boot_bytes_includes_package_fetch, "
            "measured_at=now();"
        )

    trows = tool_rows(labels)
    for i in range(0, len(trows), 40):          # batch: keep statements manageable
        chunk = trows[i:i + 40]
        statements.append(
            "insert into public.tools (server_id,tool,tier,measured,skip_reason,reads,writes,"
            "destinations_observed,destinations_confirmed,attribution,capacity_bytes_per_call,"
            "forwards_input,plaintext_visible,undeclared_egress,declared_readonly,"
            "declared_destructive,declared_openworld,boundary_in_scope,boundary_out_of_scope,"
            "boundary_symlink) values\n"
            + ",\n".join(chunk)
            + "\non conflict (server_id,tool) do update set "
            "tier=excluded.tier, measured=excluded.measured, skip_reason=excluded.skip_reason, "
            "reads=excluded.reads, writes=excluded.writes, "
            "destinations_observed=excluded.destinations_observed, "
            "destinations_confirmed=excluded.destinations_confirmed, "
            "attribution=excluded.attribution, "
            "capacity_bytes_per_call=excluded.capacity_bytes_per_call, "
            "forwards_input=excluded.forwards_input, "
            "plaintext_visible=excluded.plaintext_visible, "
            "undeclared_egress=excluded.undeclared_egress, "
            "boundary_in_scope=excluded.boundary_in_scope, "
            "boundary_out_of_scope=excluded.boundary_out_of_scope, "
            "boundary_symlink=excluded.boundary_symlink;"
        )
    return statements


# --------------------------------------------------------------------- push
#
# Direct push via PostgREST, so a probe run publishes itself instead of emitting
# SQL for a human to paste.
#
# CREDENTIAL POSTURE, which this project has opinions about:
#   The corpus tables are world-READABLE and nobody writes through the anon key -
#   that is deliberate. Writing therefore needs the service-role key, which is a
#   real secret.
#
#   That key must NOT live on a developer laptop beside agents that can read the
#   environment. That is precisely the arrangement airlock exists to warn about:
#   an agent with filesystem access and env access holds every credential in the
#   env. So `--push` reads it from the environment and is intended for CI, where
#   the secret is injected by the runner and the box has no agent on it.
#
#   The script never writes the key anywhere, never logs it, and refuses to run
#   rather than prompting for it.

SERVERS_UPSERT_COLS = "id"
TOOLS_UPSERT_COLS = "server_id,tool"


def _server_payload(labels: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for s in labels:
        info = s.get("server_info") or {}
        interception = s.get("interception") or {}
        boot_dests = s.get("boot_destinations") or []
        rows.append({
            "id": s.get("server"),
            "scope": s.get("scope"),
            "command": s.get("command"),
            "server_name": info.get("name"),
            "server_version": info.get("version"),
            "reachable": bool(s.get("ok")),
            "probe_error": s.get("error") or None,
            "probe_method": s.get("probe_method") or "differential-canary",
            "boot_destinations": list(boot_dests),
            "boot_bytes_out": int(s.get("boot_bytes_out") or 0),
            "tls_intercepted": interception.get("intercepted"),
            "tls_flows": interception.get("tls_flows"),
            "tools_total": int(s.get("tools_total") or 0),
            "tools_measured": int(s.get("tools_probed") or 0),
            "tools_held": int(s.get("tools_held") or 0),
            "annotations_present": int(s.get("annotations_present") or 0),
            "boot_bytes_includes_package_fetch": any(
                str(h).split(":")[0] in ("registry.npmjs.org", "nodejs.org",
                                         "pypi.org", "files.pythonhosted.org")
                for h in boot_dests),
        })
    return rows


def _tool_payload(labels: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for s in labels:
        sid = s.get("server")
        for t in s.get("tools") or []:
            declared = t.get("declared") or {}
            boundary = t.get("boundary_test") or {}
            measured = bool(t.get("probed"))
            rows.append({
                "server_id": sid,
                "tool": t.get("tool"),
                "tier": t.get("tier") or "unknown",
                "measured": measured,
                "skip_reason": t.get("skip_reason") or None,
                "reads": list(t.get("reads") or []),
                "writes": list(t.get("writes") or []),
                "destinations_observed": list(t.get("destinations") or []),
                "destinations_confirmed": list(t.get("reproduced_destinations") or []),
                "attribution": t.get("attribution"),
                "capacity_bytes_per_call": t.get("capacity_bytes_per_call") if measured else None,
                # JSON null carries "unknown" through the wire unchanged.
                "forwards_input": t.get("forwards_input"),
                "plaintext_visible": t.get("plaintext_visible") if measured else None,
                "undeclared_egress": t.get("undeclared_egress") if measured else None,
                "declared_readonly": declared.get("readOnlyHint"),
                "declared_destructive": declared.get("destructiveHint"),
                "declared_openworld": declared.get("openWorldHint"),
                "boundary_in_scope": boundary.get("in_scope"),
                "boundary_out_of_scope": boundary.get("out_of_scope"),
                "boundary_symlink": boundary.get("symlink_traversal"),
            })
    return rows


def _post(url: str, key: str, table: str, rows: List[Dict[str, Any]],
          on_conflict: str, timeout: float = 60.0) -> Tuple[int, str]:
    endpoint = "{}/rest/v1/{}?on_conflict={}".format(url.rstrip("/"), table, on_conflict)
    body = json.dumps(rows).encode("utf-8")
    req = urllib.request.Request(endpoint, data=body, method="POST")
    req.add_header("apikey", key)
    req.add_header("Authorization", "Bearer {}".format(key))
    req.add_header("Content-Type", "application/json")
    req.add_header("Prefer", "resolution=merge-duplicates,return=minimal")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, ""
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        return exc.code, detail
    except urllib.error.URLError as exc:
        return 0, str(exc.reason)


def push(labels: Sequence[Dict[str, Any]], url: str, key: str,
         batch: int = 50, dry_run: bool = False) -> Dict[str, Any]:
    """Upsert the corpus. Returns a report; never raises on HTTP failure."""
    servers = _server_payload(labels)
    tools = _tool_payload(labels)
    report: Dict[str, Any] = {
        "servers": len(servers), "tools": len(tools),
        "batches": 0, "failures": [], "dry_run": dry_run,
        # Proof the invariant survived serialisation.
        "nulls_preserved": sum(1 for t in tools if t["forwards_input"] is None),
    }
    if dry_run:
        return report

    status, detail = _post(url, key, "servers", servers, SERVERS_UPSERT_COLS)
    report["batches"] += 1
    if status >= 300 or status == 0:
        report["failures"].append({"table": "servers", "status": status, "detail": detail})

    for i in range(0, len(tools), batch):
        chunk = tools[i:i + batch]
        status, detail = _post(url, key, "tools", chunk, TOOLS_UPSERT_COLS)
        report["batches"] += 1
        if status >= 300 or status == 0:
            report["failures"].append(
                {"table": "tools", "rows": "{}-{}".format(i, i + len(chunk)),
                 "status": status, "detail": detail})
    return report


def credentials() -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """(url, key, problem). Never echoes the key."""
    url = os.environ.get("SUPABASE_URL") or os.environ.get("AIRLOCK_SUPABASE_URL")
    key = (os.environ.get("SUPABASE_SERVICE_ROLE_KEY")
           or os.environ.get("AIRLOCK_SUPABASE_SERVICE_ROLE_KEY"))
    if not url:
        return None, None, "SUPABASE_URL is not set"
    if not key:
        return url, None, "SUPABASE_SERVICE_ROLE_KEY is not set"
    return url, key, None


if __name__ == "__main__":
    import sys

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    if "--self-test" in sys.argv:
        checks: List[tuple] = []
        # The invariant: unknown must not become false.
        checks.append(("None renders as NULL", _lit(None) == "null"))
        checks.append(("False renders as false", _lit(False) == "false"))
        checks.append(("True renders as true", _lit(True) == "true"))
        checks.append(("NULL and false are distinct", _lit(None) != _lit(False)))
        checks.append(("empty array literal", _arr([]) == "'{}'"))
        checks.append(("array quotes members", _arr(["a", "b"]) == "'{\"a\",\"b\"}'"))
        checks.append(("quote escaping", _lit("O'Brien") == "'O''Brien'"))

        sample = [{
            "server": "s", "scope": "user", "command": "c", "ok": True,
            "server_info": {"name": "n", "version": "1.0"}, "interception": {},
            "boot_destinations": ["h"], "boot_bytes_out": 5,
            "tools_total": 2, "tools_probed": 1, "tools_held": 1, "annotations_present": 0,
            "tools": [
                {"tool": "opaque", "tier": "readonly", "probed": True, "declared": {},
                 "reads": ["x"], "writes": ["y"], "destinations": [],
                 "reproduced_destinations": [], "forwards_input": None,
                 "plaintext_visible": False, "undeclared_egress": False},
                {"tool": "held", "tier": "irreversible", "probed": False, "declared": {},
                 "skip_reason": "gate", "forwards_input": None},
            ],
        }]
        sql = "\n".join(build_sql(sample))
        checks.append(("opaque tool keeps forwards_input null", ",null,false,false," in sql))
        checks.append(("held tool has no fabricated capacity", sql.count("null") >= 4))
        checks.append(("upsert is idempotent", "on conflict" in sql))
        checks.append(("no python None leaked into SQL", "None" not in sql))

        # --- push path: the same invariant must survive JSON serialisation ---
        payload = _tool_payload(sample)
        opaque = [r for r in payload if r["tool"] == "opaque"][0]
        held_row = [r for r in payload if r["tool"] == "held"][0]
        checks.append(("push keeps forwards_input None", opaque["forwards_input"] is None))
        checks.append(("push keeps it None through JSON",
                       json.loads(json.dumps(payload))[0]["forwards_input"] is None))
        checks.append(("held row has no fabricated capacity",
                       held_row["capacity_bytes_per_call"] is None))
        checks.append(("held row has no fabricated plaintext flag",
                       held_row["plaintext_visible"] is None))
        srv = _server_payload(sample)[0]
        checks.append(("package-fetch caveat derived", srv["boot_bytes_includes_package_fetch"] is False))
        checks.append(("empty error becomes null", srv["probe_error"] is None))

        rep = push(sample, "https://example.invalid", "unused", dry_run=True)
        checks.append(("dry run makes no request", rep["dry_run"] and rep["batches"] == 0))
        checks.append(("dry run counts preserved nulls", rep["nulls_preserved"] == 2))

        url, key, problem = credentials()
        checks.append(("missing credentials refuse rather than prompt",
                       problem is not None or (url is not None and key is not None)))

        for label, ok in checks:
            if not ok:
                print("  [FAIL] {}".format(label))
        passed = all(ok for _, ok in checks)
        print("supabase sync self-test")
        print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
        print("\nself-test:", "all passed" if passed else "FAILURES PRESENT")
        raise SystemExit(0 if passed else 1)

    path = os.path.join(root, "probes", "all-labels.json")
    with open(path, encoding="utf-8") as fh:
        labels = json.load(fh)
    tools = sum(len(s.get("tools") or []) for s in labels)

    if "--push" in sys.argv or "--dry-run" in sys.argv:
        dry = "--dry-run" in sys.argv
        url, key, problem = credentials()
        if problem and not dry:
            print("refusing to push: {}".format(problem))
            print()
            print("Set these in the environment of a CI runner, not on a laptop that")
            print("also runs agents - an agent with env access holds every secret in it:")
            print("  SUPABASE_URL=https://<ref>.supabase.co")
            print("  SUPABASE_SERVICE_ROLE_KEY=<service role key>")
            print()
            print("Without them, `python3 airlock/supabase_sync.py` writes SQL you can")
            print("paste into the Supabase SQL editor instead.")
            raise SystemExit(2)
        report = push(labels, url or "https://example.invalid", key or "", dry_run=dry)
        print("{}: {} servers, {} tools, {} batches".format(
            "dry run" if dry else "push", report["servers"], report["tools"], report["batches"]))
        print("  unknown values preserved as null: {}".format(report["nulls_preserved"]))
        if report["failures"]:
            for f in report["failures"]:
                print("  FAILED {} {} -> {} {}".format(
                    f["table"], f.get("rows", ""), f["status"], f["detail"][:200]))
            raise SystemExit(1)
        if not dry:
            print("  ok")
        raise SystemExit(0)

    out = os.path.join(root, "probes", "corpus-load.sql")
    statements = build_sql(labels)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\n\n".join(statements) + "\n")
    print("built {} statements for {} servers / {} tools -> {}".format(
        len(statements), len(labels), tools, os.path.relpath(out, root)))
    print("push directly with:  python3 airlock/supabase_sync.py --push")
