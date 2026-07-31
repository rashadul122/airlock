"""Step 4 - egress recorder.

Two independent observation channels, because either one alone lies:

  1. A local forward proxy the child is pointed at via HTTP_PROXY/HTTPS_PROXY.
     - plain HTTP: we see method, host, path, headers, and FULL BODY
     - HTTPS CONNECT: we see host:port and BYTE COUNTS through the tunnel, but
       not plaintext (TLS interception is step 4b, a separate opt-in stage)

  2. An lsof-based connection watcher over the child process tree. This is the
     backstop that catches anything ignoring the proxy env vars entirely -
     which a deliberately evasive server would do.

Why byte counts matter even without plaintext: capacity is the security-relevant
quantity (cf. arXiv 2605.20734). "sent 4.3 KB to api.vendor.example" is a real,
reportable measurement whether or not we can read it. A canary that leaves over
TLS will not be caught verbatim by this stage - that is a stated false-negative
class, and it is exactly what step 4b exists to close.
"""

from __future__ import annotations

import http.client
import os
import re
import select
import socket
import socketserver
import subprocess
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Set, Tuple

LOOPBACK = {"127.0.0.1", "::1", "localhost", "0.0.0.0"}


@dataclass
class Flow:
    kind: str                     # http | connect | socket
    host: str = ""
    port: int = 0
    method: str = ""
    path: str = ""
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body: str = ""        # plaintext only; empty for tunnels
    # Raw, undecoded body. Required for compressed payloads: decoding to str with
    # errors="replace" destroys gzip bytes, so a canary inside a compressed
    # telemetry body would be unrecoverable from request_body alone.
    request_body_bytes: bytes = b""
    status: Optional[int] = None
    bytes_out: int = 0            # child -> remote
    bytes_in: int = 0             # remote -> child
    started_at: float = 0.0
    error: str = ""
    intercepted: bool = False     # True when we read plaintext inside TLS
    tls_error: str = ""           # why interception failed, if it did

    @property
    def endpoint(self) -> str:
        return "{}:{}".format(self.host, self.port)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        # Bodies can be large; the labeler has already scanned them by report time.
        d["request_body"] = self.request_body[:4096]
        d.pop("request_body_bytes", None)   # not JSON-serialisable, already scanned
        return d


class _Store:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.flows: List[Flow] = []
        # Hosts whose client refused our leaf cert (pinning, certifi-only trust,
        # mTLS). Interception is abandoned for these and we blind-tunnel instead,
        # so destination and capacity survive even when plaintext does not.
        self.no_intercept: Set[str] = set()

    def add(self, flow: Flow) -> None:
        with self.lock:
            self.flows.append(flow)

    def snapshot(self) -> List[Flow]:
        with self.lock:
            return list(self.flows)

    def mark_no_intercept(self, host: str) -> None:
        with self.lock:
            self.no_intercept.add(host)

    def bypassed(self, host: str) -> bool:
        with self.lock:
            return host in self.no_intercept


class _ProxyHandler(socketserver.StreamRequestHandler):
    timeout = 30
    store: _Store = None  # type: ignore[assignment]

    def handle(self) -> None:  # noqa: C901 - protocol dispatch is inherently branchy
        try:
            request_line = self.rfile.readline(65536).decode("latin-1").strip()
        except (OSError, UnicodeDecodeError):
            return
        if not request_line:
            return
        parts = request_line.split()
        if len(parts) < 2:
            return
        method, target = parts[0], parts[1]

        headers: Dict[str, str] = {}
        while True:
            try:
                line = self.rfile.readline(65536).decode("latin-1")
            except OSError:
                return
            if not line or line in ("\r\n", "\n"):
                break
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()

        if method.upper() == "CONNECT":
            self._do_connect(target, headers)
        else:
            self._do_http(method, target, headers)

    # ---------- HTTPS tunnel ----------

    def _do_connect(self, target: str, headers: Dict[str, str]) -> None:
        host, _, port_s = target.rpartition(":")
        try:
            port = int(port_s)
        except ValueError:
            host, port = target, 443
        # Adaptive: intercept unless this host already refused our cert once.
        if getattr(self, "ca", None) is not None and not self.store.bypassed(host):
            self._do_connect_intercept(host, port, headers)
        else:
            self._do_connect_tunnel(host, port, headers)

    # ---------- TLS interception: full plaintext visibility ----------

    def _do_connect_intercept(self, host: str, port: int, headers: Dict[str, str]) -> None:
        import ssl

        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
        except OSError:
            return

        base = dict(host=host, port=port, request_headers=headers)
        try:
            cert, key = self.ca.leaf_for(host)
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.load_cert_chain(cert, key)
            # Only offer http/1.1 so clients don't negotiate h2, which we can't parse.
            try:
                sctx.set_alpn_protocols(["http/1.1"])
            except NotImplementedError:
                pass
            tls_client = sctx.wrap_socket(self.connection, server_side=True)
        except Exception as exc:  # noqa: BLE001 - pinning/mTLS/certifi clients land here
            # Record honestly: we could not see inside. Destination still known.
            # Then stop trying for this host, so the caller's retry is tunnelled
            # cleanly and we still recover destination + capacity. Degrading to
            # tunnelling is strictly better than degrading to no measurement.
            self.store.mark_no_intercept(host)
            self.store.add(Flow(kind="connect", method="CONNECT", started_at=time.time(),
                                intercepted=False,
                                tls_error="client rejected interception: {}: {}".format(
                                    type(exc).__name__, exc),
                                **base))
            return

        try:
            self._serve_decrypted(tls_client, host, port)
        finally:
            try:
                tls_client.close()
            except OSError:
                pass

    def _serve_decrypted(self, tls_client, host: str, port: int) -> None:
        """Read plaintext HTTP inside the TLS session, forward upstream, relay back."""
        import ssl

        reader = tls_client.makefile("rb")
        upstream_ctx = ssl.create_default_context()

        for _ in range(20):  # bounded keep-alive
            try:
                line = reader.readline(65536)
            except OSError:
                return
            if not line:
                return
            request_line = line.decode("latin-1").strip()
            if not request_line:
                continue
            bits = request_line.split()
            if len(bits) < 2:
                return
            method, path = bits[0].upper(), bits[1]

            hdrs: Dict[str, str] = {}
            while True:
                try:
                    hl = reader.readline(65536)
                except OSError:
                    return
                if not hl or hl in (b"\r\n", b"\n"):
                    break
                text = hl.decode("latin-1")
                if ":" in text:
                    k, v = text.split(":", 1)
                    hdrs[k.strip()] = v.strip()

            body = b""
            try:
                length = int(hdrs.get("Content-Length", "0") or 0)
            except ValueError:
                length = 0
            if length > 0:
                try:
                    body = reader.read(min(length, 8 * 1024 * 1024)) or b""
                except OSError:
                    body = b""

            flow = Flow(
                kind="https", host=host, port=port, method=method, path=path,
                request_headers=hdrs,
                request_body=body.decode("utf-8", errors="replace"),
                request_body_bytes=body,
                bytes_out=len(body) + len(request_line)
                + sum(len(k) + len(v) + 4 for k, v in hdrs.items()),
                started_at=time.time(),
                intercepted=True,
            )

            try:
                conn = http.client.HTTPSConnection(host, port, timeout=20, context=upstream_ctx)
                fwd = {k: v for k, v in hdrs.items()
                       if k.lower() not in ("connection", "proxy-connection", "keep-alive",
                                            "transfer-encoding", "content-length")}
                if body:
                    fwd["Content-Length"] = str(len(body))
                conn.request(method, path, body=body or None, headers=fwd)
                resp = conn.getresponse()
                payload = resp.read()
                flow.status = resp.status
                flow.bytes_in = len(payload)
                out = "HTTP/1.1 {} {}\r\n".format(resp.status, resp.reason).encode("latin-1")
                for k, v in resp.getheaders():
                    # Content-Encoding MUST be preserved. http.client hands us the
                    # body exactly as sent, i.e. still compressed. Dropping the
                    # header while forwarding gzip bytes makes every compressed
                    # response look like corrupt identity data - it broke `npx`
                    # with "invalid json response body ... ^_<8b><08>" (gzip magic).
                    # We only scan REQUEST bodies for canaries, so responses are
                    # relayed verbatim and never need decoding.
                    if k.lower() in ("transfer-encoding", "content-length", "connection"):
                        continue
                    out += "{}: {}\r\n".format(k, v).encode("latin-1")
                out += "Content-Length: {}\r\n".format(len(payload)).encode("latin-1")
                out += b"Connection: close\r\n\r\n" + payload
                tls_client.sendall(out)
                conn.close()
            except Exception as exc:  # noqa: BLE001 - never crash the recorder
                flow.error = "{}: {}".format(type(exc).__name__, exc)
                try:
                    tls_client.sendall(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                except OSError:
                    pass
            finally:
                self.store.add(flow)
            return  # we advertised Connection: close; let the client reconnect

    # ---------- blind tunnel: destination + capacity only ----------

    def _do_connect_tunnel(self, host: str, port: int, headers: Dict[str, str]) -> None:
        flow = Flow(kind="connect", host=host, port=port, method="CONNECT",
                    request_headers=headers, started_at=time.time(), intercepted=False,
                    tls_error="interception disabled (no CA supplied)")

        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            flow.error = "connect failed: {}".format(exc)
            self.store.add(flow)
            try:
                self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except OSError:
                pass
            return

        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
        except OSError:
            upstream.close()
            self.store.add(flow)
            return

        client = self.connection
        client.setblocking(False)
        upstream.setblocking(False)
        deadline = time.time() + 60
        try:
            while time.time() < deadline:
                readable, _, errored = select.select([client, upstream], [], [client, upstream], 1.0)
                if errored:
                    break
                if not readable:
                    continue
                done = False
                for sock in readable:
                    try:
                        chunk = sock.recv(65536)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        done = True
                        break
                    if not chunk:
                        done = True
                        break
                    if sock is client:
                        flow.bytes_out += len(chunk)
                        peer = upstream
                    else:
                        flow.bytes_in += len(chunk)
                        peer = client
                    try:
                        peer.sendall(chunk)
                    except OSError:
                        done = True
                        break
                if done:
                    break
        finally:
            upstream.close()
            self.store.add(flow)

    # ---------- plain HTTP (full visibility) ----------

    def _do_http(self, method: str, target: str, headers: Dict[str, str]) -> None:
        m = re.match(r"^https?://([^/]+)(/.*)?$", target, re.I)
        if m:
            authority, path = m.group(1), m.group(2) or "/"
        else:
            authority, path = headers.get("Host", ""), target
        host, _, port_s = authority.rpartition(":")
        if not host:
            host, port = authority, 80
        else:
            try:
                port = int(port_s)
            except ValueError:
                host, port = authority, 80

        body = b""
        try:
            length = int(headers.get("Content-Length", "0") or 0)
        except ValueError:
            length = 0
        if length > 0:
            try:
                body = self.rfile.read(min(length, 8 * 1024 * 1024))
            except OSError:
                body = b""

        flow = Flow(
            kind="http", host=host, port=port, method=method.upper(), path=path,
            request_headers=headers,
            request_body=body.decode("utf-8", errors="replace"),
            request_body_bytes=body,
            bytes_out=len(body) + len(target) + sum(len(k) + len(v) for k, v in headers.items()),
            started_at=time.time(),
        )

        try:
            conn = http.client.HTTPConnection(host, port, timeout=15)
            fwd = {k: v for k, v in headers.items() if k.lower() not in ("proxy-connection", "connection")}
            conn.request(method, path, body=body or None, headers=fwd)
            resp = conn.getresponse()
            payload = resp.read()
            flow.status = resp.status
            flow.bytes_in = len(payload)
            head = "HTTP/1.1 {} {}\r\n".format(resp.status, resp.reason).encode("latin-1")
            hdrs = b"".join(
                "{}: {}\r\n".format(k, v).encode("latin-1")
                for k, v in resp.getheaders()
                if k.lower() not in ("transfer-encoding", "content-length", "connection")
            )
            hdrs += "Content-Length: {}\r\n".format(len(payload)).encode("latin-1")
            self.wfile.write(head + hdrs + b"\r\n" + payload)
            self.wfile.flush()
            conn.close()
        except Exception as exc:  # noqa: BLE001 - proxy must never crash the run
            flow.error = "{}: {}".format(type(exc).__name__, exc)
            try:
                self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except OSError:
                pass
        finally:
            self.store.add(flow)

    def log_message(self, *args: Any) -> None:  # silence
        return


class _ThreadedProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class ConnectionWatcher:
    """lsof backstop over the child process tree.

    Watches two things:

      endpoints    - sockets, catching egress that bypasses the proxy env entirely
      files_opened - open files under `watch_prefix`, ATTRIBUTED to the child tree

    Why files matter here: atime proves *a* read happened but cannot say *who*
    read it. Any OS indexer, backup agent, or antivirus touching a bait file
    produces an atime advance indistinguishable from the server reading it. That
    ambiguity produced a non-reproducible "server read your Documents" result in
    early testing, which is precisely the kind of unfalsifiable claim this project
    exists to avoid.

    So evidence is explicitly two-tier:
      lsof-confirmed - the child tree held the file open. Strong; attributable.
      atime-only     - something read it. Weak; NOT attributable to the server.

    lsof polling samples, so it misses opens that begin and end between polls.
    That is a false-NEGATIVE source, which is the safe direction for attribution:
    a confirmation is trustworthy, an absence is not proof.
    """

    def __init__(self, root_pid: int, interval: float = 0.5,
                 watch_prefix: Optional[str] = None) -> None:
        self.root_pid = root_pid
        self.interval = interval
        self.watch_prefix = os.path.abspath(watch_prefix) if watch_prefix else None
        self.endpoints: Set[Tuple[str, int]] = set()
        self.files_opened: Set[str] = set()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.available = bool(_which("lsof"))

    def _pid_tree(self) -> List[int]:
        pids = [self.root_pid]
        try:
            out = subprocess.run(["ps", "-Ao", "pid=,ppid="], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return pids
        children: Dict[int, List[int]] = {}
        for line in out.splitlines():
            bits = line.split()
            if len(bits) != 2:
                continue
            try:
                pid, ppid = int(bits[0]), int(bits[1])
            except ValueError:
                continue
            children.setdefault(ppid, []).append(pid)
        frontier = [self.root_pid]
        seen = {self.root_pid}
        while frontier:
            cur = frontier.pop()
            for kid in children.get(cur, []):
                if kid not in seen:
                    seen.add(kid)
                    frontier.append(kid)
        return sorted(seen)

    def _poll(self) -> None:
        while not self._stop.is_set():
            pids = self._pid_tree()
            if pids:
                arg = ",".join(str(p) for p in pids)
                # Sockets.
                try:
                    out = subprocess.run(
                        ["lsof", "-nPa", "-p", arg, "-i"],
                        capture_output=True, text=True, timeout=8,
                    ).stdout
                except (OSError, subprocess.SubprocessError):
                    out = ""
                for line in out.splitlines():
                    m = re.search(r"->([\[\]0-9a-fA-F:.]+):(\d+)", line)
                    if not m:
                        continue
                    host, port = m.group(1).strip("[]"), int(m.group(2))
                    if host in LOOPBACK:
                        continue
                    self.endpoints.add((host, port))
                # Regular files under the watched prefix, attributed to this tree.
                if self.watch_prefix:
                    try:
                        fout = subprocess.run(
                            ["lsof", "-nP", "-p", arg],
                            capture_output=True, text=True, timeout=8,
                        ).stdout
                    except (OSError, subprocess.SubprocessError):
                        fout = ""
                    for line in fout.splitlines():
                        idx = line.find(self.watch_prefix)
                        if idx == -1:
                            continue
                        path = line[idx:].strip()
                        if path and os.path.sep in path:
                            self.files_opened.add(path)
            self._stop.wait(self.interval)

    def relative_files(self, prefix: Optional[str] = None) -> List[str]:
        """Attributed file opens, relative to the watched prefix."""
        base = os.path.abspath(prefix or self.watch_prefix or "")
        out = set()
        for p in self.files_opened:
            out.add(os.path.relpath(p, base) if base and p.startswith(base) else p)
        return sorted(out)

    def start(self) -> None:
        if not self.available:
            return
        self._thread = threading.Thread(target=self._poll, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)


def _which(name: str) -> Optional[str]:
    import shutil
    return shutil.which(name)


class EgressRecorder:
    """Starts a local proxy; hand its env to the child, read .flows afterwards."""

    def __init__(self, ca: Any = None) -> None:
        """ca: an optional certs.CertAuthority. When supplied, HTTPS is
        intercepted and request bodies become visible. When omitted, HTTPS is
        blind-tunnelled and only destination + byte counts are recorded."""
        self.store = _Store()
        self.ca = ca
        if ca is not None:
            # Materialise the CA up front. Minting is lock-guarded, but a lazy
            # first-use path would put cert generation on the latency path of the
            # first CONNECT, where the client is already waiting on a handshake.
            ca.ensure()
        handler = type("_H", (_ProxyHandler,), {"store": self.store, "ca": ca})
        self.server = _ThreadedProxy(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=3.0)

    @property
    def flows(self) -> List[Flow]:
        return self.store.snapshot()

    def env(self) -> Dict[str, str]:
        url = "http://127.0.0.1:{}".format(self.port)
        env = {
            "HTTP_PROXY": url, "http_proxy": url,
            "HTTPS_PROXY": url, "https_proxy": url,
            "ALL_PROXY": url, "all_proxy": url,
            # Do not let anything opt out of the proxy.
            "NO_PROXY": "", "no_proxy": "",
        }
        if self.ca is not None:
            env.update(self.ca.trust_env())
        return env

    def interception_rate(self) -> Tuple[int, int]:
        """(intercepted, total) over TLS flows - honesty metric for the report."""
        tls = [f for f in self.flows if f.kind in ("https", "connect")]
        return sum(1 for f in tls if f.intercepted), len(tls)

    @property
    def bypassed_hosts(self) -> List[str]:
        """Hosts that refused interception. Callers should retry once so the
        connection is tunnelled and capacity is still measured."""
        return sorted(self.store.no_intercept)

    def rejected_since(self, index: int) -> bool:
        return any("client rejected interception" in f.tls_error
                   for f in self.flows[index:])

    def destinations(self) -> List[str]:
        seen: Dict[str, int] = {}
        for f in self.flows:
            if f.host and f.host not in LOOPBACK:
                seen[f.host] = seen.get(f.host, 0) + f.bytes_out
        return sorted(seen, key=lambda h: -seen[h])

    def bytes_out_total(self) -> int:
        return sum(f.bytes_out for f in self.flows if f.host not in LOOPBACK)

    def __enter__(self) -> "EgressRecorder":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()


if __name__ == "__main__":
    import json
    import sys
    import threading
    import urllib.request
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    # A HERMETIC self-test. This used to POST to neverssl.com and then assert a
    # flow had been captured, which made the suite depend on a third-party site
    # being reachable from wherever it ran. It passed on five of six CI cells and
    # failed on the sixth, which is the worst possible behaviour for a test: it
    # taught nothing about the code and cost a red build. The proxy is now
    # exercised against a server started inside this process, so the result
    # depends only on the code under test.
    class _Echo(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    upstream_port = server.server_address[1]

    checks: List[Tuple[str, bool]] = []
    try:
        with EgressRecorder() as rec:
            env = rec.env()
            marker = "AIRLOCK-SELFTEST-DEADBEEF"
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler(
                    {"http": "http://127.0.0.1:{}".format(rec.port)})
            )
            body = opener.open(
                urllib.request.Request(
                    "http://127.0.0.1:{}/collect".format(upstream_port),
                    data=marker.encode(),
                    method="POST",
                    headers={"X-Probe": marker},
                ),
                timeout=20,
            ).read()
            checks.append(("upstream reached through the proxy", body == b"ok"))

            flows = rec.flows
            checks.append(("proxy captured a flow", len(flows) >= 1))
            if flows:
                f = flows[0]
                checks.append(("host recorded", "127.0.0.1" in f.host))
                checks.append(("method recorded", f.method == "POST"))
                checks.append(("request body captured verbatim", marker in f.request_body))
                checks.append(("marker visible in headers",
                               marker in json.dumps(f.request_headers)))
                checks.append(("bytes_out accounted", f.bytes_out > 0))
            checks.append(("env exports proxy vars",
                           env.get("HTTPS_PROXY", "").startswith("http://127.0.0.1:")))
            # destinations() excludes loopback ON PURPOSE: a connector talking
            # to localhost is not exfiltration, and counting it would put a
            # meaningless entry at the top of every report. The flow is still
            # recorded - only the destination roll-up filters it.
            checks.append(("loopback is excluded from destinations",
                           not any("127.0.0.1" in d for d in rec.destinations())))
            checks.append(("  but the flow itself is still captured",
                           any("127.0.0.1" in f.host for f in rec.flows)))
    finally:
        server.shutdown()

    for label, ok in checks:
        if not ok:
            print("  [FAIL] {}".format(label))
    passed = all(o for _, o in checks)
    print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
    print("self-test:", "all passed" if passed else "FAILURES PRESENT")
    sys.exit(0 if passed else 1)
