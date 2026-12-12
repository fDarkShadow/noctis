#!/usr/bin/env python3
"""TRENDnet TV-IP ptcmd.cgi command injection mock (no CVE).

TVIP_MODE:
  vuln     /cgi/maker/ptcmd.cgi?cmd=;echo NOCTIS$((a*b)); runs an emulated shell echo, but only with
           the maker account's Basic credentials; everything else needs a login (401, realm netcam)
  patched  ptcmd.cgi is gone (404 after the login)
  open     honeypot: runs the command without any login
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TVIP_MODE", "patched")
MAKER = "Basic " + base64.b64encode(b"productmaker:ftvsbannedcode").decode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        auth = self.headers.get("Authorization", "")
        if MODE != "open" and auth != MAKER:
            self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="netcam"'})
            return
        if parts.path == "/cgi/maker/ptcmd.cgi" and MODE in ("vuln", "open"):
            cmd = unquote(parts.query)
            m = re.search(r";echo NOCTIS\$\(\((\d+)\*(\d+)\)\);", cmd)
            out = "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))) if m else ""
            self._send(200, out)
            return
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
