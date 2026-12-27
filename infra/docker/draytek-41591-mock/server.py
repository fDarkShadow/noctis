#!/usr/bin/env python3
"""DrayTek Vigor firmware version mock (CVE-2024-41591).

DRAY_MODE
  vuln      Vigor 3910 (model in the / title), firmware 4.3.2.6
  uimodel   Vigor 2962 named only by the get_ui_model request, firmware 4.4.2
  eol       Vigor 2862 (model in the login page heading), firmware 3.9.9.2
  patched   Vigor 3910, firmware 4.3.2.8
  other     a login page of another product carrying a fwver value
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DRAY_MODE", "patched")
VERSIONS = {"vuln": "4.3.2.6", "uimodel": "4.4.2", "eol": "3.9.9.2", "patched": "4.3.2.8", "other": "1.0.0"}


def login(version):
    heading = "<span>Vigor 2862</span>" if MODE == "eol" else ""
    return ('<html><head><title>Vigor Login Page</title></head><body>DrayTek Corp. ' + heading +
            '<script>var c={fwver:"' + version + '",issecmodel:parseInt("0")};</script></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/weblogin.htm":
            if MODE == "other":
                return self._send(200, '<html><title>Router login</title><script>var c={fwver:"1.0.0"};</script></html>')
            return self._send(200, login(VERSIONS[MODE]))
        if path == "/" and MODE in ("vuln", "patched"):
            return self._send(200, "<html><head><title>Vigor 3910 Series</title></head></html>")
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if MODE == "uimodel" and urlsplit(self.path).path == "/cgi-bin/mainfunction.cgi" and "action=get_ui_model" in data:
            return self._send(200, "Vigor2962", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
