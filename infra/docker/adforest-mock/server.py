#!/usr/bin/env python3
"""AdForest theme stylesheet: vuln 6.0.12, patched 6.0.13, other (another theme with an old version)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("ADFOREST_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        base = os.environ.get("ADFOREST_BASE", "")
        if self.path != base + "/wp-content/themes/adforest/style.css":
            return self._send(404, "Not found")
        name = "Twenty Ten" if MODE == "other" else "AdForest"
        ver = os.environ.get("ADFOREST_VERSION") or ("6.0.13" if MODE == "patched" else "6.0.12")
        self._send(200, "/*\nTheme Name: %s\nAuthor: ScriptsBundle\nVersion: %s\n*/\n" % (name, ver), "text/css")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
