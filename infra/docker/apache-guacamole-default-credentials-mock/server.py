#!/usr/bin/env python3
"""Apache Guacamole token API mock. GUAC_MODE: vuln (guacadmin/guacadmin gets an authToken), patched (every login
refused with 403), acceptall (every credential gets a token -> the random-credentials control suppresses),
nojson (token body sent as text/plain -> no finding). GUAC_PREFIX: servlet path of the app (default "", e.g. /guacamole)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("GUAC_MODE", "patched")
PREFIX = os.environ.get("GUAC_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode("latin-1")))
        if urlsplit(self.path).path != PREFIX + "/api/tokens":
            return self._send(404, "Not found", "text/plain")
        user = form.get("username", "")
        ok = MODE == "acceptall" or (MODE in ("vuln", "nojson") and user == "guacadmin" and form.get("password") == "guacadmin")
        if not ok:
            return self._send(403, '{"message":"Permission Denied.","translatableMessage":{"key":"APP.TEXT_UNTRANSLATED"},"statusCode":null,"expected":null,"type":"INVALID_CREDENTIALS"}')
        body = '{"authToken":"9a1c0b6e5d2f4f0c8a77d3c6e21b5f90","username":"%s","dataSource":"mysql","availableDataSources":["mysql","mysql-shared"]}' % user
        self._send(200, body, "text/plain" if MODE == "nojson" else "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
