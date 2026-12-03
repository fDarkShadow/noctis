#!/usr/bin/env python3
"""Mock for the PLANEX CS-W50HD hardcoded web account.

Feed: tests/vulnerabilities/planex/CVE-2017-12574.yaml
(NASL 2018/planex/gb_planex_csw50hd_hardcode_cred_vuln.nasl).

The CGI pages sit behind HTTP Basic auth (/.htpasswd); the live view (/) is public.
PLANEX_MODE:
  vuln     — supervisor:dangerous opens /cgi-bin/info.cgi (firmware < 030720)
  patched  — firmware 030720 no longer injects the account: it gets 401
  anycred  — broken auth: any credential opens the page (feed must stay silent)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PLANEX_MODE", "patched")
REALM = 'Basic realm="IP Camera"'

HOME_PAGE = (
    "<html><head><title>CS-W50HD</title></head><body>"
    "<img src='/cgi-bin/snapshot.cgi'><a href='/cgi-bin/info.cgi'>Information</a></body></html>"
)
INFO_PAGE = (
    "<html><head><title>IP CAM Information</title></head><body>"
    "<h2>IP CAM Information</h2><table>"
    "<tr><td>Model</td><td>CS-W50HD</td></tr>"
    "<tr><td>IP CAM ID</td><td>PCI-0A1B2C</td></tr>"
    "<tr><td>Firmware</td><td>030620</td></tr>"
    "<tr><td>Network type</td><td>Wireless</td></tr>"
    "<tr><td>WiFi Mac Address</td><td>00:22:CF:0A:1B:2C</td></tr>"
    "</table></body></html>"
)
DENIED_PAGE = "<html><head><title>401 Unauthorized</title></head><body>Authorization required</body></html>"


def _creds(header):
    if not header or not header.startswith("Basic "):
        return None
    try:
        user, sep, pw = base64.b64decode(header[6:].strip()).decode("latin1").partition(":")
    except Exception:
        return None
    return (user, pw) if sep else None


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
        if MODE == "vuln":
            return c == ("supervisor", "dangerous")
        if MODE == "anycred":
            return True
        return False

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self._send(200, HOME_PAGE)
        if path == "/cgi-bin/info.cgi":
            if not self._authorized():
                return self._send(401, DENIED_PAGE, extra={"WWW-Authenticate": REALM})
            return self._send(200, INFO_PAGE)
        return self._send(404, "Not found", ct="text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
