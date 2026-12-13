#!/usr/bin/env python3
# Mock for CVE-2014-4980 — Tenable Nessus Web UI unauthenticated /server/properties.
#
# NESSUS_MODE
#   vuln    : /server/properties answers the properties JSON without a session.
#   patched : /server/properties answers 403 (token required).
#   blanket : every /server/* path answers the properties JSON (the absent-path
#             control must keep it from being reported).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NESSUS_MODE", "patched")
PROPS = (
    '{"reply":{"contents":{"server_properties":{"loaded_plugin_set":"201407101015",'
    '"scanner_boottime":1405000000,"server_version":"5.2.5","web_server_version":"2.3.2"}}}}'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "vuln" and path == "/server/properties":
            self._send(200, PROPS)
        elif MODE == "blanket" and path.startswith("/server/"):
            self._send(200, PROPS)
        elif path.startswith("/server/"):
            self._send(403, '{"error":"Invalid token"}')
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
