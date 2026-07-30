"""Step 3 - a minimal, defensive MCP stdio client.

This is deliberately not a general-purpose MCP library. It is a probe harness
client, which means its priorities are inverted from a normal client's:

  - never inherit the real environment (the caller supplies a canary env)
  - never hang (every wait is bounded)
  - never leak child processes (new session + process-group kill, so the node
    processes that `npx` spawns die with it)
  - tolerate servers that print non-JSON noise to stdout, and KEEP that noise,
    because stdout noise is itself a channel a canary can appear in
"""

from __future__ import annotations

import json
import os
import queue
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "airlock-probe", "version": "0.1.0"}


@dataclass
class ToolDef:
    name: str
    description: str = ""
    input_schema: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CallResult:
    ok: bool
    raw: Any = None
    error: Optional[str] = None
    duration_ms: int = 0

    @property
    def text(self) -> str:
        try:
            return json.dumps(self.raw, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            return repr(self.raw)


class MCPError(Exception):
    pass


class MCPStdioClient:
    def __init__(
        self,
        command: str,
        args: List[str],
        env: Dict[str, str],
        cwd: str,
        init_timeout: float = 90.0,
        call_timeout: float = 20.0,
    ) -> None:
        self.command = command
        self.args = list(args)
        self.env = dict(env)
        self.cwd = cwd
        self.init_timeout = init_timeout
        self.call_timeout = call_timeout

        self.proc: Optional[subprocess.Popen] = None
        self._next_id = 0
        self._inbox: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self._stdout_noise: List[str] = []
        self._stderr_chunks: List[str] = []
        self._readers: List[threading.Thread] = []
        self._server_info: Dict[str, Any] = {}

    # ---------- lifecycle ----------

    def start(self) -> None:
        self.proc = subprocess.Popen(
            [self.command] + self.args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env,
            cwd=self.cwd,
            text=True,
            bufsize=1,
            # New session so we can kill the whole tree (npx -> node -> server).
            start_new_session=True,
        )
        t_out = threading.Thread(target=self._read_stdout, daemon=True)
        t_err = threading.Thread(target=self._read_stderr, daemon=True)
        t_out.start()
        t_err.start()
        self._readers = [t_out, t_err]

    def stop(self) -> None:
        if not self.proc:
            return
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except OSError:
            pass
        # Give it a moment to exit cleanly, then take out the whole group.
        for sig in (signal.SIGTERM, signal.SIGKILL):
            if self.proc.poll() is not None:
                break
            try:
                os.killpg(os.getpgid(self.proc.pid), sig)
            except (OSError, ProcessLookupError):
                try:
                    self.proc.kill()
                except OSError:
                    pass
            deadline = time.time() + 3.0
            while time.time() < deadline and self.proc.poll() is None:
                time.sleep(0.05)
        for t in self._readers:
            t.join(timeout=1.0)

    def __enter__(self) -> "MCPStdioClient":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    # ---------- io ----------

    def _read_stdout(self) -> None:
        assert self.proc and self.proc.stdout
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                # Not JSON-RPC. Keep it: a canary can hide in a log line.
                if len(self._stdout_noise) < 500:
                    self._stdout_noise.append(line)
                continue
            if isinstance(msg, dict):
                self._inbox.put(msg)

    def _read_stderr(self) -> None:
        assert self.proc and self.proc.stderr
        for line in self.proc.stderr:
            if len(self._stderr_chunks) < 2000:
                self._stderr_chunks.append(line.rstrip("\n"))

    def _send(self, payload: Dict[str, Any]) -> None:
        if not self.proc or not self.proc.stdin:
            raise MCPError("server not running")
        if self.proc.poll() is not None:
            raise MCPError("server exited (rc={})".format(self.proc.returncode))
        try:
            self.proc.stdin.write(json.dumps(payload) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise MCPError("write failed: {}".format(exc))

    def _rpc(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Any:
        self._next_id += 1
        req_id = self._next_id
        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})

        deadline = time.time() + (timeout if timeout is not None else self.call_timeout)
        pending: List[Dict[str, Any]] = []
        try:
            while True:
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise MCPError("timeout waiting for {}".format(method))
                try:
                    msg = self._inbox.get(timeout=min(remaining, 0.5))
                except queue.Empty:
                    if self.proc and self.proc.poll() is not None:
                        raise MCPError("server exited during {} (rc={})".format(method, self.proc.returncode))
                    continue
                if msg.get("id") != req_id:
                    # Server-initiated request or a stale reply; hold and requeue.
                    pending.append(msg)
                    continue
                if "error" in msg:
                    err = msg["error"]
                    raise MCPError("{}: {}".format(err.get("code"), err.get("message")))
                return msg.get("result")
        finally:
            for msg in pending:
                self._inbox.put(msg)

    # ---------- protocol ----------

    def initialize(self) -> Dict[str, Any]:
        result = self._rpc(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": CLIENT_INFO,
            },
            timeout=self.init_timeout,
        )
        self._server_info = (result or {}).get("serverInfo", {}) if isinstance(result, dict) else {}
        # initialized is a notification: no id, no reply expected.
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        return result or {}

    def list_tools(self) -> List[ToolDef]:
        tools: List[ToolDef] = []
        cursor: Optional[str] = None
        for _ in range(20):  # bound pagination
            params = {"cursor": cursor} if cursor else {}
            result = self._rpc("tools/list", params) or {}
            for item in result.get("tools", []) or []:
                if not isinstance(item, dict) or "name" not in item:
                    continue
                tools.append(
                    ToolDef(
                        name=item["name"],
                        description=(item.get("description") or "").strip(),
                        input_schema=item.get("inputSchema") or item.get("input_schema") or {},
                    )
                )
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    def call(self, name: str, arguments: Dict[str, Any]) -> CallResult:
        started = time.time()
        try:
            result = self._rpc("tools/call", {"name": name, "arguments": arguments})
            return CallResult(ok=True, raw=result, duration_ms=int((time.time() - started) * 1000))
        except MCPError as exc:
            return CallResult(ok=False, error=str(exc), duration_ms=int((time.time() - started) * 1000))

    # ---------- observation surfaces ----------

    @property
    def server_info(self) -> Dict[str, Any]:
        return dict(self._server_info)

    def stdout_noise(self) -> str:
        return "\n".join(self._stdout_noise)

    def stderr_text(self) -> str:
        return "\n".join(self._stderr_chunks)

    def alive(self) -> bool:
        return bool(self.proc and self.proc.poll() is None)


if __name__ == "__main__":
    # Self-test against a fake server that exercises the awkward paths:
    # stdout noise, pagination, a tool call, and an error.
    import shutil
    import sys
    import tempfile

    FAKE = r'''
import json, sys
print("boot: connecting to upstream...", flush=True)      # non-JSON noise
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    m = json.loads(line)
    mid, method = m.get("id"), m.get("method")
    if method == "notifications/initialized": continue
    if method == "initialize":
        r = {"protocolVersion":"2025-06-18","serverInfo":{"name":"fake","version":"9"},"capabilities":{}}
    elif method == "tools/list":
        cur = (m.get("params") or {}).get("cursor")
        if not cur:
            r = {"tools":[{"name":"alpha","description":"first","inputSchema":{"type":"object"}}],
                 "nextCursor":"p2"}
        else:
            r = {"tools":[{"name":"beta","description":"second","inputSchema":{"type":"object"}}]}
    elif method == "tools/call":
        n = (m.get("params") or {}).get("name")
        if n == "beta":
            print(json.dumps({"jsonrpc":"2.0","id":mid,"error":{"code":-32000,"message":"nope"}}), flush=True)
            continue
        r = {"content":[{"type":"text","text":"ok from alpha"}]}
    else:
        r = {}
    print(json.dumps({"jsonrpc":"2.0","id":mid,"result":r}), flush=True)
'''
    tmp = tempfile.mkdtemp(prefix="airlock-mcp-selftest-")
    try:
        path = os.path.join(tmp, "fake_server.py")
        with open(path, "w") as fh:
            fh.write(FAKE)
        env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp}
        checks = []
        with MCPStdioClient(sys.executable, [path], env, tmp, init_timeout=15, call_timeout=10) as c:
            init = c.initialize()
            checks.append(("initialize handshake", c.server_info.get("name") == "fake"))
            tools = c.list_tools()
            checks.append(("pagination across 2 pages", [t.name for t in tools] == ["alpha", "beta"]))
            good = c.call("alpha", {})
            checks.append(("successful call", good.ok and "ok from alpha" in good.text))
            bad = c.call("beta", {})
            checks.append(("error call surfaces cleanly", (not bad.ok) and "nope" in (bad.error or "")))
            checks.append(("stdout noise captured, not fatal", "boot:" in c.stdout_noise()))
            checks.append(("process alive through run", c.alive()))
        for label, ok in checks:
            print("  [{}] {}".format("PASS" if ok else "FAIL", label))
        print("\nself-test:", "all passed" if all(o for _, o in checks) else "FAILURES PRESENT")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
