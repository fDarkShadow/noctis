#!/usr/bin/env python3
"""Tenda W15E mock (CVE-2026-30140). TENDA_MODE: vuln, patched (login redirect) or catchall (config on every path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TENDA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        config = ("#The following line must not be removed.\nDefault\nlan.ip=192.168.0.1\n"
                  "sys.userpass=NOCTIS_MOCK_SECRET\nsys.baseuserpass=NOCTIS_MOCK_SECRET\nwl0.ssid=Tenda\n")
        if MODE == "catchall" or (MODE == "vuln" and self.path == "/cgi-bin/DownloadCfg/RouterCfm.jpg"):
            return self._send(200, config, "image/jpeg")
        if self.path.startswith("/cgi-bin/DownloadCfg/"):
            return self._send(302, "", headers=[("Location", "/login.html")])
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
