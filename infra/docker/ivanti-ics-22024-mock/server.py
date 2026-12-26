#!/usr/bin/env python3
"""Mock Ivanti Connect Secure for CVE-2024-22024 (XXE in saml-sso.cgi)."""
import base64
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("ICS_22024_MODE", "patched")
VERSION = os.environ.get("ICS_22024_VERSION") or ("22.5R2.2" if MODE == "vuln" else "22.5R2.3")
# "other": a different appliance that prints the same version string.
OTHER = os.environ.get("ICS_22024_PRODUCT") == "other"
# Only the vulnerable parser follows external entities.
XXE = MODE == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if OTHER:
            self._send(200, f"<html>Portal build {VERSION}</html>")
        elif self.path == "/dana-na/auth/url_default/welcome.cgi":
            self._send(200, '<html><form action="/dana-na/auth/url_default/login.cgi">'
                            f'<input type="hidden" name="productVersion" value="{VERSION}"></form></html>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if OTHER or self.path != "/dana-na/auth/saml-sso.cgi" or "SAMLRequest" not in form:
            self._send(404, "Not found")
            return
        xml = base64.b64decode(form["SAMLRequest"][0]).decode("utf-8", "replace")
        m = re.search(r'<!ENTITY\s+%\s+\S+\s+SYSTEM\s+"(http://[^"]+)"', xml)
        if XXE and m:
            try:
                urllib.request.urlopen(m.group(1), timeout=4)
            except Exception:
                pass
        self._send(200, "<html>SAML processing</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
