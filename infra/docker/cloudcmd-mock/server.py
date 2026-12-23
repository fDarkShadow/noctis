#!/usr/bin/env python3
"""Cloud Commander with authentication: before 19.21.4 the rename handler runs ahead of it."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("CLOUDCMD_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode(errors="replace")


    def _challenge(self):
        realm = "Files" if VARIANT == "other" else "Cloud Commander"
        self._send(401, "401 Unauthorized", "text/plain", [("WWW-Authenticate", f'Basic realm="{realm}"')])

    def do_GET(self):
        if VARIANT == "noauth":
            self._send(200, "<title>Cloud Commander</title>", "text/html")
        else:
            self._challenge()

    def do_PUT(self):
        raw = self._body()
        # "other": a server with its own login that parses bodies first
        open_route = VULN or VARIANT in ("noauth", "other")
        if self.path != "/rename" or not open_route:
            self._challenge()
            return
        try:
            json.loads(raw)
        except ValueError:
            self._send(404, "Unexpected token 'o', \"noctis-probe\" is not valid JSON", "text/html")
            return
        self._send(200, "rename: ok", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
