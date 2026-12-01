#!/usr/bin/env python3
"""MobileIron Core/Connector mock for CVE-2020-15505.

Models the unauthenticated Hessian-deserialization sink reachable through the
`/mifs/.;/services/LogService` servlet security-filter bypass.

Vuln mode exposes two behaviours a real vulnerable instance would show:

  1. The unauthenticated bypass path is reachable (fails-open filter) and
     reflects a caller-supplied `probe` marker on a GET — the inert exposure
     signal (no deserialization).
  2. A POST carrying a Hessian-serialized JNDI gadget (Content-Type
     application/x-hessian) is "deserialized": the mock parses the attacker
     LDAP URL embedded in the gadget and performs the outbound JNDI lookup it
     describes — a benign HTTP GET to the attacker's host/token (the OOB
     beacon), exactly as a vulnerable target's JNDI resolution would. This
     models the real deserialization -> outbound-lookup sink; it runs no
     command, writes nothing and reads nothing back (mirrors the log4shell
     mock's JNDI callback).

Patched mode: the servlet filter no longer fails open — the bypass path is
blocked (403) on every method, so neither the marker is reflected nor the
gadget is deserialized, and no beacon fires.

Pure string/URL handling only — no subprocess, eval, real deserialization or
disk I/O. The one outbound socket is the modelled JNDI lookup to the OOB server.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("MOBILEIRON_MODE", "patched") == "vuln"

# The attacker LDAP URL embedded (ASCII) inside the Hessian gadget's jndiName
# string: ldap://<host:port>/<token>. Captured host:port and token are used to
# model the JNDI resolution as a benign HTTP beacon.
_JNDI_RE = re.compile(rb"ldap://([^/\x00-\x20]+)/([0-9A-Fa-f\-]+)")


def _jndi_lookup(body):
    """Model the deserialization -> JNDI lookup: beacon the attacker host/token."""
    m = _JNDI_RE.search(body or b"")
    if not m:
        return
    host_port = m.group(1).decode("latin-1")
    token = m.group(2).decode("latin-1")
    try:
        urllib.request.urlopen(f"http://{host_port}/{token}", timeout=5)
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _marker(self):
        qs = parse_qs(urlsplit(self.path).query)
        return (qs.get("probe") or [""])[0]

    def _is_bypass(self):
        return "services/LogService" in urlsplit(self.path).path

    def do_GET(self):
        if self._is_bypass():
            if VULN_MODE:
                marker = self._marker()
                body = (
                    "NOCTIS_MOBILEIRON_CONFIRMED\n"
                    "MobileIron LogService (Hessian) reached via /mifs/.;/ "
                    "fails-open filter.\n"
                    f"probe={marker}\n"
                )
                self._send(200, body, ct="application/x-hessian")
            else:
                # Patched: the servlet filter no longer fails open.
                self._send(403, "403 Forbidden")
            return
        # Normal /mifs/ paths: benign, never reflect the marker (so a feed's
        # control request cannot see it).
        self._send(404, "404 Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if self._is_bypass():
            if VULN_MODE:
                # Deserialize the Hessian gadget: perform the JNDI lookup it
                # carries (the OOB beacon). Benign — no code runs.
                _jndi_lookup(body)
                self._send(200, "NOCTIS_MOBILEIRON_DESERIALIZED\n",
                           ct="application/x-hessian")
            else:
                self._send(403, "403 Forbidden")
            return
        self._send(404, "404 Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
