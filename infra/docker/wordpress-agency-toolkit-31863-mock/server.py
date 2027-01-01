#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
from urllib.parse import parse_qs

# vuln: anonymous export. legacy: 1.0.14 export field. blocked: POST filtered. attachall: every POST sends the file. patched: 1.0.26. absent: no plugin.
MODE = os.environ.get("AGENCY_TOOLKIT_31863_MODE", "patched")
PREFIX = os.environ.get("AGENCY_TOOLKIT_31863_PREFIX", "")
VERSION = {"patched": "1.0.26", "legacy": "1.0.14"}.get(MODE, "1.0.24")
README = "=== Agency Toolkit ===\nContributors: x\nStable tag: " + VERSION + "\n\n== Changelog ==\n\n= " + VERSION + " =\n* Release.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "absent" and self.path == PREFIX + "/wp-content/plugins/agency-toolkit/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found", "text/html")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        fields = parse_qs(raw)
        export = ("export" if MODE == "legacy" else "agency_toolkit_export") in fields
        if self.path == PREFIX + "/" and (MODE == "attachall" or (MODE in ("vuln", "legacy") and export)):
            self._send(200, "[]", "application/json",
                       [("Content-disposition", "attachment; filename=agency-toolkit.json")])
        elif MODE == "blocked":
            self._send(403, "Forbidden", "text/html")
        else:
            self._send(200, "<html><body>home</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
