#!/usr/bin/env python3
"""SQLBot Excel upload mock (CVE-2025-69285).

SQLBOT_MODE: vuln (1.4.0: the handler is reachable without a token) | patched (1.5.0: 401) | other (another upload API).
A file name with an accepted extension would be written by the real product: the mock answers 500 so a probe that sends one fails.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SQLBOT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path.split("?", 1)[0] != "/api/v1/datasource/uploadExcel":
            return self._send(404, '{"detail":"Not Found"}')
        if MODE == "other":
            return self._send(400, '{"error":"unsupported file type"}')
        if MODE != "vuln":
            return self._send(401, '"Authentication invalid\u3010Miss Token[X-SQLBOT-TOKEN]!\u3011"')
        m = re.search(r'name="file"; filename="([^"]*)"', body)
        if not m:
            return self._send(422, '{"detail":[{"type":"missing","loc":["body","file"]}]}')
        if m.group(1).lower().endswith(("xlsx", "xls", "csv")):
            return self._send(500, '"file written"')
        return self._send(400, '"Only support .xlsx/.xls/.csv"')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
