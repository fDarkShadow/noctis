#!/usr/bin/env python3
"""Mock for the Datum Systems PSM satellite modem (SnIP) default web account.

Feed: tests/vulnerabilities/datum-psm/datum-psm-default-credentials.yaml
(CVE-2014-2951 default admin/admin; CVE-2014-2950 tracked, NASL 2014/gb_datum_systems_psm_mult_vuln.nasl).

The whole web UI sits behind HTTP Basic auth, realm "SnIP" (all modes).
DATUM_MODE:
  vuln     — admin:admin opens /sys-status.html (LAN Ethernet / SnIP Ver / HDLC_IPADDR)
  patched  — the default password was changed: admin:admin gets 401
  anycred  — broken auth: any password for admin opens the status page (feed must stay silent)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DATUM_MODE", "patched")
REALM = 'Basic realm="SnIP Configuration"'

STATUS_PAGE = (
    "<html><head><title>System Status</title></head><body><table>"
    "<tr><td><b>SnIP Ver:</b></td><td>2.31</td></tr>"
    "<tr><td>LAN Ethernet</td><td>Up 100 Mbps</td></tr>"
    "<tr><td>HDLC_IPADDR</td><td>10.0.0.1</td></tr>"
    "</table></body></html>"
)
INDEX_PAGE = "<html><body><h1>PSM-500 Satellite Modem</h1><a href='/sys-status.html'>Status</a></body></html>"


def _creds(header):
    if not header or not header.startswith("Basic "):
        return None
    try:
        return base64.b64decode(header[6:].strip()).decode("latin1")
    except Exception:
        return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        c = _creds(self.headers.get("Authorization"))
        if c is None:
            return False
        user, _, pw = c.partition(":")
        if MODE == "vuln":
            return user == "admin" and pw == "admin"
        if MODE == "anycred":
            return user == "admin"
        return False  # patched: default password changed

    def do_GET(self):
        path = self.path.split("?")[0]
        if not self._authorized():
            return self._send(401, "<html><body>401 Unauthorized</body></html>",
                              extra={"WWW-Authenticate": REALM})
        if path in ("/", "/index.html"):
            return self._send(200, INDEX_PAGE)
        if path == "/sys-status.html":
            return self._send(200, STATUS_PAGE)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
