#!/usr/bin/env python3
"""WWBN AVideo Live statistics mock (CVE-2026-88874).

AVLIVE_MODE: vuln (29.0), patched (29.1.0), other (answers 200 to everything).
AVLIVE_STREAM=none: no password-protected stream is live.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AVLIVE_MODE", "patched")
VULN = MODE == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if self.path == "/plugin/Live/stats.json.php":
            apps = [{"name": "open", "isPasswordProtected": False, "key": "publickey", "m3u8": "/live/publickey/index.m3u8"}]
            if os.environ.get("AVLIVE_STREAM") != "none":
                app = {"name": "members", "isPasswordProtected": True}
                if VULN:
                    app.update({"key": "mockstreamkey", "m3u8": "/live/mockstreamkey/index.m3u8"})
                apps.append(app)
            return self._send(200, json.dumps({"applications": apps, "hidden_applications": []}), "application/json")
        if self.path == "/view/about.php":
            version = "29.0" if VULN else "30.2"
            return self._send(200, f"<html><title>About &middot; AVideo</title><footer> Powered by AVideo \u00ae Platform v{version}\n</footer></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
