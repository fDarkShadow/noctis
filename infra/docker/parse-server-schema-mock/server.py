#!/usr/bin/env python3
"""Mock of the Parse Server _SCHEMA deletion (CVE-2026-116165).

PARSESCHEMA_MODE: vuln (8.6.100), patched (8.6.101), token (vulnerable, application ID NOCTIS_APP only),
other (another product)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PARSESCHEMA_MODE", "patched")

APPS = {"NOCTIS_APP"} if MODE == "token" else {"myAppId"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def _parse(self):
        self._body()
        path = urlsplit(self.path).path
        if MODE == "other" or not path.startswith("/parse/classes/_SCHEMA"):
            return self._json(404, {"error": "Not found"})
        if self.headers.get("X-Parse-Application-Id") not in APPS:
            return self._json(403, {"error": "unauthorized"})
        if self.command == "DELETE" and MODE in ("vuln", "token") and path != "/parse/classes/_SCHEMA":
            return self._json(404, {"code": 101, "error": "Object not found."})
        return self._json(400, {"code": 119, "error": "Permission denied"})

    do_GET = _parse
    do_DELETE = _parse


if __name__ == "__main__":
    serve(Handler, HTTPServer)
