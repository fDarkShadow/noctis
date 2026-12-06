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
     describes — an LDAP anonymous bind + search on the attacker's token DN
     (the OOB beacon), exactly as a vulnerable target's JNDI resolution would. This
     models the real deserialization -> outbound-lookup sink; it runs no
     command, writes nothing and reads nothing back (mirrors the log4shell
     mock's JNDI LDAP lookup).

Patched mode: the servlet filter no longer fails open — the bypass path is
blocked (403) on every method, so neither the marker is reflected nor the
gadget is deserialized, and no beacon fires.

Pure string/URL handling only — no subprocess, eval, real deserialization or
disk I/O. The one outbound socket is the modelled JNDI lookup to the OOB server.
"""
import os
import re
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("MOBILEIRON_MODE", "patched") == "vuln"

# The attacker LDAP URL embedded (ASCII) inside the Hessian gadget's jndiName
# string: ldap://<host:port>/<token>. Captured host:port and token are used to
# model the JNDI resolution as a real LDAP bind + search on the token DN.
_JNDI_RE = re.compile(rb"ldap://([^/\x00-\x20]+)/([0-9A-Fa-f\-]+)")


def _ber(tag, content):
    """One BER TLV (short or long definite length)."""
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + content


def _ldap_lookup(host_port, dn):
    """Do what a JVM's JNDI LDAP lookup does: anonymous bind, then a search
    whose base DN is the URL path. Nothing is fetched over HTTP."""
    host, _, port = host_port.rpartition(":")
    if not host:
        host, port = host_port, "389"
    with socket.create_connection((host, int(port)), timeout=5) as s:
        s.settimeout(5)
        # BindRequest v3, empty name, simple auth "" (bytes a real JVM sends)
        s.sendall(bytes.fromhex("300c020101600702010304008000"))
        if not s.recv(4096).startswith(b"\x30"):
            return
        search = (_ber(0x04, dn.encode()) + _ber(0x0a, b"\x00") + _ber(0x0a, b"\x03")
                  + _ber(0x02, b"\x00") + _ber(0x02, b"\x00") + _ber(0x01, b"\x00")
                  + _ber(0x87, b"objectClass") + _ber(0x30, b""))
        s.sendall(_ber(0x30, _ber(0x02, b"\x02") + _ber(0x63, search)))
        s.recv(4096)
        s.sendall(bytes.fromhex("30050201034200"))  # UnbindRequest


def _jndi_lookup(body):
    """Model the deserialization -> JNDI lookup: LDAP bind + search on the token DN."""
    m = _JNDI_RE.search(body or b"")
    if not m:
        return
    host_port = m.group(1).decode("latin-1")
    token = m.group(2).decode("latin-1")
    try:
        _ldap_lookup(host_port, token)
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
