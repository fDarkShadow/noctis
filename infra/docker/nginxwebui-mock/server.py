#!/usr/bin/env python3
"""nginxWebUI runCmd (CVE-2023-54419). Nothing is executed: the echoed arithmetic is computed.

NGINXWEBUI_MODE: vuln (3.4.8), patched (3.5.8: login redirect), echo (reflects the command
without running it).
"""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NGINXWEBUI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path != "/AdminPage/conf/runCmd":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(302, "", headers=[("Location", "/adminPage/login")])
        cmd = form.get("cmd", [""])[0]
        out = ""
        found = re.fullmatch(r"hostname & echo NOCTIS\$\(\((\d+)\*(\d+)\)\) nginx", cmd)
        if MODE == "vuln" and found:
            out = f"nginxwebui<br>NOCTIS{int(found[1]) * int(found[2])} nginx"
        self._send(200, json.dumps({"success": True, "obj": f"<span>{cmd}</span><br>{out}<br>"}),
                   "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
