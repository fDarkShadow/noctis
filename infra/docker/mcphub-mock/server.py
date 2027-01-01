#!/usr/bin/env python3
"""MCPHub runtime configuration mock (CVE-2025-13822). MOCK_VARIANT: other (another product), dev (no version)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VERSION = "dev" if VARIANT == "dev" else ("0.10.6" if VULN else "0.11.0")
NAME = "otherhub" if VARIANT == "other" else "mcphub"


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not Found")
        path = url.path[len(PREFIX):]
        route = query.get("rest_route", [""])[0]
        if path == "/config":
            data = {"basePath": PREFIX, "version": VERSION, "name": NAME}
            return self._send(200, json.dumps({"success": True, "data": data}, separators=(",", ":")),
                              "application/json; charset=utf-8")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
