#!/usr/bin/env python3
"""Xerte Online Toolkits elFinder connector mock (redirect without exit in vuln mode)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("XERTE_MODE", "patched")
CONNECTOR = "/editor/elfinder/php/connector.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", headers=None, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        base = "/xerteonlinetoolkits" if MODE == "vuln_subdir" else ""
        if path != base + CONNECTOR:
            return self._send(404, "Not Found")
        login = {"location": "../../../index.php"}
        if MODE == "vuln":
            return self._send(302, "Invalid upload location", login)
        if MODE == "vuln_subdir":
            # older build: no parameter check, elFinder itself answers
            return self._send(302, '{"error":["errUnknownCmd"]}', login)
        if MODE == "other":
            # an elFinder connector that serves anonymous users on purpose: no login redirect
            return self._send(200, '{"error":["errUnknownCmd"]}')
        return self._send(302, "", login)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
