#!/usr/bin/env python3
"""WordPress with the My Wp Brand plugin (CVE-2024-49694).

MWB_MODE: vuln      1.1.2, mwb_style_ajax answers anonymous calls with 200 "0"
          patched   1.1.3, the anonymous hook is gone: 400 "0"
          inactive  1.1.2 files present, plugin not active: 400 "0"
          catchall  patched readme, every admin-ajax action answers 200 "0"
          catchall-old  1.1.2 readme, every admin-ajax action answers 200 "0"
          other     another plugin's readme under the same path
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MWB_MODE", "patched")
VERSION = "1.1.3" if MODE in ("patched", "catchall") else "1.1.2"
NAME = "Brand Toolbox" if MODE == "other" else "My Wp Brand – Hide menu & Hide Plugin"
README = f"=== {NAME} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* release\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/my-wp-brand/readme.txt":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        hooked = MODE == "vuln" and form.get("action") == ["mwb_style_ajax"]
        if hooked or MODE.startswith("catchall"):
            self._send(200, "0")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
