#!/usr/bin/env python3
"""LibreNMS API. Modes: vuln, patched, no_token, open_api."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LIBRENMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        token = self._body().get("api_token")
        if urlsplit(self.path).path != "/api/v0/system":
            self._send(404, {"message": "Not Found"})
            return
        # one stored token hash starts with "7"; MySQL compares it equal to the integer 7
        matched = MODE == "vuln" and isinstance(token, int) and token == 7
        if MODE == "open_api" or matched:
            self._send(200, {"status": "ok", "system": [{"local_ver": "26.7.0"}], "count": 1})
        else:
            self._send(401, {"message": "Unauthenticated."})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
