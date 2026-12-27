#!/usr/bin/env python3
"""Alfresco server information (CVE-2024-40347). Modes (MOCK_MODE): vuln, patched; MOCK_VERSION and MOCK_EDITION override the release."""
import os
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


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
        if urlsplit(self.path).path != "/alfresco/service/api/server":
            return self._send(404, "Not found")
        version = os.environ.get("MOCK_VERSION") or ("23.2.1 (r96-b4)" if MODE == "vuln" else "23.3.0 (r12-b5)")
        edition = os.environ.get("MOCK_EDITION") or "Enterprise"
        self._send(200, '{\n   "data":\n   {\n      "edition": "' + edition + '",\n      "version": "' + version +
                        '",\n      "schema": "17003"\n   }\n}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
