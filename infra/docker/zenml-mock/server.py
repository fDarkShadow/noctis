#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from html import escape
from mocklib import serve

MODE = os.environ.get("ZENML_MODE", "patched")
# vuln: ZenML 0.57.1, patched: 0.58.0 (shapes of the real zenml-server images); other: a different API at the same path.
VERSION = {"vuln": "0.57.1", "patched": "0.58.0", "other": "0.57.1", "old": "0.56.4", "legacy": "0.57.1"}[MODE]
LEGACY = "true" if MODE == "legacy" else "false"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/v1/info":
            if MODE == "other":
                self._send(200, '{"name":"inventory","version":"0.57.1"}', "application/json")
            else:
                self._send(200, '{"id":"c7236df5-2f66-43da-9ec2-7304f61d6414","version":"%s","active":false,"debug":false,'
                                '"deployment_type":"other","database_type":"sqlite","auth_scheme":"OAUTH2_PASSWORD_BEARER","use_legacy_dashboard":%s}' % (VERSION, LEGACY),
                           "application/json")
        else:
            self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
