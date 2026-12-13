#!/usr/bin/env python3
# Mock for CVE-2018-8755 — NuCom NC-WR644GACV /cgi-bin/config_download.cgi?action=download
# (reconstructed from the OpenVAS check: the script answers a login-less request with the
# configuration backup as a Content-Disposition attachment named default.cfg).
#
# NUCOM_MODE
#   vuln     : action=download returns the attachment (mock config, no real secrets).
#   patched  : the script asks for a login (302 to /login.htm).
#   blanket  : attaches default.cfg to EVERY request of the script — the control must keep it clean.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("NUCOM_MODE", "patched")
CONFIG = b"# NOCTIS_NUCOM_MOCK_CONFIG\nadmin_pass=NOCTIS_MOCK\nwpa_key=NOCTIS_MOCK\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != "/cgi-bin/config_download.cgi":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        action = dict(parse_qsl(parts.query)).get("action", "")
        attach = (("Content-Disposition", 'attachment; filename="default.cfg"'),)
        if MODE == "vuln" and action == "download":
            self._send(200, CONFIG, "application/octet-stream", attach)
        elif MODE == "blanket":
            self._send(200, CONFIG, "application/octet-stream", attach)
        elif MODE == "vuln":
            self._send(200, "<html><body>NuCom router</body></html>")
        else:
            self._send(302, "", "text/html", (("Location", "/login.htm"),))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
