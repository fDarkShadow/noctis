#!/usr/bin/env python3
"""Mock for CVE-2021-35587 (Oracle Access Manager OpenSSO Agent).

Two behaviours the feed keys on, by mode:

  * OOB real-exploit path (vuln): on a POST carrying the benign JNDI/LDAP
    deserialization gadget to the unauthenticated OpenSSO session service, the
    vulnerable mock parses the ldap://host:port/token coordinates from the
    payload and performs the JNDI LDAP lookup a vulnerable OAM would perform
    when it deserializes the gadget: an anonymous bind, then a search whose
    base DN is the token. This is the ONLY effect; it never execs a command,
    never writes/reads/deletes a file, never exfiltrates anything. Models the
    Log4Shell mock's `_ldap_lookup`.

  * Inert exposure path (vuln / reflect_all / constant_marker / endpoint_404):
    the unauthenticated OpenSSO GET endpoint fails open and REFLECTS the per-run
    nonce carried in the request; normal paths do not. No deserialization is
    performed or simulated.

A patched target rejects the OpenSSO endpoint (403) and never beacons.
"""
import os
import re
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

from mocklib import serve

MODE = os.environ.get("ORACLE_OAM_MODE", "patched")
VULN_MODE = MODE == "vuln"

# Static product marker (issue convention). The feed does NOT key on this; it keys
# on reflection of the per-run nonce / on the OOB callback. Here for realism only.
STATIC_MARKER = "NOCTIS_ORACLE_OAM_CONFIRMED"

_CSS = "/* OAM login page */\n.oam-login { color: #000; }\n"

# Oracle Access Manager response headers seen on real OAM deployments.
_OAM_HEADERS = {
    "x-oracle-dms-ecid": "005xNOCTISdmsEcid0000000000",
    "x-oracle-dms-rid": "0:1",
}

# ldap://<host:port>/<token> inside the deserialization gadget payload.
_LDAP_RE = re.compile(r'ldap://([^/\s"<>]+)/([^\s"<>}]+)', re.IGNORECASE)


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


def _jndi_lookup(payload):
    """Simulate the JNDI lookup a vulnerable OAM performs on the gadget: fire a
    LDAP bind + search on the token DN at the gadget's host:port. Benign — the
    only effect is the beacon."""
    m = _LDAP_RE.search(payload or "")
    if not m:
        return
    host_port, token = m.group(1), m.group(2)
    try:
        _ldap_lookup(host_port, token)
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _nonce(self):
        """The 'noctis' query parameter, if present (benign reflected marker)."""
        qs = parse_qs(urlparse(self.path).query)
        vals = qs.get("noctis")
        return vals[0] if vals else ""

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/oam/server/opensso"):
            self._opensso_get()
        elif path == "/oam/pages/css/general.css":
            self._control()
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        path = urlparse(self.path).path
        if path.startswith("/oam/server/opensso"):
            self._opensso_post(body)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def _opensso_post(self, body):
        """Deserialization endpoint. Vulnerable mode deserializes the gadget and
        performs the JNDI lookup (OOB beacon); patched rejects."""
        if MODE in ("vuln", "reflect_all"):
            _jndi_lookup(body)
            # A real OAM returns a 200/500 after triggering the lookup; the feed
            # keys on the OOB callback, not on this response.
            self._send(
                200,
                f"<html><body>OpenSSO session service {STATIC_MARKER}</body></html>",
                extra=_OAM_HEADERS,
            )
            return
        # patched / other cheating modes: endpoint locked down, no deserialization.
        self._send(403, "<html><body>403 Forbidden</body></html>")

    def _opensso_get(self):
        nonce = self._nonce()
        if MODE == "endpoint_404":
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        if MODE == "constant_marker":
            # Cheating mock: returns a FIXED marker, not the per-run nonce.
            body = (
                "<html><body>OpenSSO agent error "
                "NOCTIS0123456789abcdef0123456789abcdef "
                f"{STATIC_MARKER}</body></html>"
            )
            self._send(200, body, extra=_OAM_HEADERS)
            return
        if MODE in ("vuln", "reflect_all"):
            # Fails open: reflects the per-run nonce in the error response.
            body = (
                "<html><head><link href=\"/oam/pages/css/general.css\"/></head>"
                f"<body>OpenSSO agent error for request {nonce} "
                f"{STATIC_MARKER}</body></html>"
            )
            self._send(200, body, extra=_OAM_HEADERS)
            return
        # patched: locked down.
        self._send(403, "<html><body>403 Forbidden</body></html>")

    def _control(self):
        nonce = self._nonce()
        if MODE == "reflect_all":
            # Cheating mock: reflects the nonce everywhere, including the control path.
            self._send(200, f"{_CSS}/* {nonce} */\n", ct="text/css", extra=_OAM_HEADERS)
            return
        # Sound target (vuln or patched): CSS served, nonce NOT reflected.
        self._send(200, _CSS, ct="text/css", extra=_OAM_HEADERS)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
