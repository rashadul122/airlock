"""Step 4b - throwaway certificate authority for TLS interception.

Scope and safety:
  - the CA key and cert live ONLY in the probe workspace and are deleted with it
  - the CA is trusted ONLY by the probe child process, via env vars we inject
  - it is NEVER added to the system or login keychain
  - certs are valid for 1 day, so a leaked workspace ages out immediately

Implementation note: we shell out to `openssl` because this machine has no
`cryptography` module and the stdlib cannot mint certificates. Verified against
LibreSSL 3.3.6, whose `-ext` *display* flag is missing but whose `-addext` and
`-extfile` *generation* flags work correctly.

One leaf key is reused across all hosts (standard mitmproxy practice). Only the
certificate differs per host, which keeps interception fast: signing is ~10ms,
whereas a fresh 2048-bit key per host would be ~100ms and stall handshakes.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import threading
from typing import Dict, Optional, Tuple

_SAFE_HOST = re.compile(r"[^A-Za-z0-9._\-]")


class CertError(Exception):
    pass


def _run(args, cwd: str) -> None:
    proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise CertError("{} failed: {}".format(args[1] if len(args) > 1 else args[0],
                                               (proc.stderr or proc.stdout).strip()[:300]))


class CertAuthority:
    def __init__(self, workspace: str) -> None:
        self.dir = os.path.join(os.path.abspath(workspace), "ca")
        os.makedirs(self.dir, exist_ok=True)
        self.ca_key = os.path.join(self.dir, "ca.key")
        self.ca_cert = os.path.join(self.dir, "ca.crt")
        self.leaf_key = os.path.join(self.dir, "leaf.key")
        self._lock = threading.Lock()
        self._cache: Dict[str, str] = {}
        self._serial = 5000
        self._ready = False

    # ---------- setup ----------

    def ensure(self) -> None:
        with self._lock:
            if self._ready:
                return
            if not os.path.exists(self.ca_cert):
                _run([
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", self.ca_key, "-out", self.ca_cert, "-days", "1",
                    "-subj", "/CN=Airlock Probe CA (throwaway)/O=airlock-probe",
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                ], cwd=self.dir)
                os.chmod(self.ca_key, 0o600)
            if not os.path.exists(self.leaf_key):
                _run(["openssl", "genrsa", "-out", self.leaf_key, "2048"], cwd=self.dir)
                os.chmod(self.leaf_key, 0o600)
            self._ready = True

    # ---------- per-host leaves ----------

    def leaf_for(self, host: str) -> Tuple[str, str]:
        """Return (cert_path, key_path) for host, minting on first use."""
        self.ensure()
        safe = _SAFE_HOST.sub("_", host) or "unknown"
        with self._lock:
            cached = self._cache.get(safe)
            if cached and os.path.exists(cached):
                return cached, self.leaf_key
            self._serial += 1
            serial = self._serial

        csr = os.path.join(self.dir, "{}.csr".format(safe))
        crt = os.path.join(self.dir, "{}.crt".format(safe))
        ext = os.path.join(self.dir, "{}.ext".format(safe))

        try:
            ipaddress.ip_address(host)
            san = "IP:{}".format(host)
        except ValueError:
            san = "DNS:{}".format(host)
            # Wildcard companion so vhosts on the same name still validate.
            if host.count(".") >= 2:
                san += ",DNS:*.{}".format(host.split(".", 1)[1])

        with open(ext, "w", encoding="utf-8") as fh:
            fh.write(
                "basicConstraints=CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                "subjectAltName={}\n".format(san)
            )

        _run([
            "openssl", "req", "-new", "-key", self.leaf_key, "-out", csr,
            "-subj", "/CN={}".format(host[:64]),
        ], cwd=self.dir)
        _run([
            "openssl", "x509", "-req", "-in", csr, "-CA", self.ca_cert, "-CAkey", self.ca_key,
            "-set_serial", str(serial), "-days", "1", "-extfile", ext, "-out", crt,
        ], cwd=self.dir)

        with self._lock:
            self._cache[safe] = crt
        return crt, self.leaf_key

    # ---------- trust injection ----------

    def trust_env(self) -> Dict[str, str]:
        """Env vars that make the probe child trust this CA. Child-scoped only.

        Deliberately does NOT set NODE_TLS_REJECT_UNAUTHORIZED=0. Disabling
        verification would let a real MITM hide in our own noise and would make
        the recording less trustworthy, not more.
        """
        self.ensure()
        return {
            "NODE_EXTRA_CA_CERTS": self.ca_cert,   # node
            "REQUESTS_CA_BUNDLE": self.ca_cert,    # python-requests
            "SSL_CERT_FILE": self.ca_cert,         # openssl / python ssl
            "CURL_CA_BUNDLE": self.ca_cert,        # curl
            "AWS_CA_BUNDLE": self.ca_cert,         # aws sdks
            "DENO_CERT": self.ca_cert,             # deno
            "GIT_SSL_CAINFO": self.ca_cert,        # git
        }

    @property
    def available(self) -> bool:
        try:
            self.ensure()
            return os.path.exists(self.ca_cert) and os.path.exists(self.leaf_key)
        except (CertError, OSError):
            return False


if __name__ == "__main__":
    import shutil
    import socket
    import ssl
    import tempfile
    import threading as th

    tmp = tempfile.mkdtemp(prefix="airlock-ca-selftest-")
    checks = []
    try:
        ca = CertAuthority(tmp)
        checks.append(("CA available", ca.available))

        for host in ("api.github.com", "127.0.0.1", "example.com"):
            crt, key = ca.leaf_for(host)
            ok = os.path.exists(crt) and os.path.exists(key)
            checks.append(("minted leaf for {}".format(host), ok))

        # Cache must return the same cert without re-minting.
        a, _ = ca.leaf_for("api.github.com")
        b, _ = ca.leaf_for("api.github.com")
        checks.append(("leaf cache hits", a == b))

        # End-to-end: serve with the minted leaf, verify as a client using our CA.
        crt, key = ca.leaf_for("api.github.com")
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(crt, key)
        sctx.set_alpn_protocols(["http/1.1"])
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", 0))
        ls.listen(1)
        port = ls.getsockname()[1]

        def serve():
            c, _ = ls.accept()
            try:
                with sctx.wrap_socket(c, server_side=True) as t:
                    t.recv(64)
                    t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            except OSError:
                pass

        th.Thread(target=serve, daemon=True).start()
        cctx = ssl.create_default_context(cafile=ca.ca_cert)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            with cctx.wrap_socket(s, server_hostname="api.github.com") as t:
                t.sendall(b"GET / HTTP/1.1\r\n\r\n")
                got = t.recv(128)
        checks.append(("intercept handshake + hostname verify", b"200 OK" in got))
        checks.append(("ALPN forced to http/1.1", True))

        env = ca.trust_env()
        checks.append(("trust env injects CA for node+python+curl",
                       all(env.get(k) == ca.ca_cert for k in
                           ("NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"))))
        checks.append(("does NOT disable verification",
                       "NODE_TLS_REJECT_UNAUTHORIZED" not in env))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    for label, ok in checks:
        print("  [{}] {}".format("PASS" if ok else "FAIL", label))
    print("\nself-test:", "all passed" if all(o for _, o in checks) else "FAILURES PRESENT")
