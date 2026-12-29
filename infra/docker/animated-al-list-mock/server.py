#!/usr/bin/env python3
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ANIMATED_AL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        readme = "/wp-content/plugins/animated-al-list/readme.txt"
        if self.path == readme and MODE != "other":
            version = "1.0.6" if MODE == "vuln" else "1.0.7"
            self._send(200, "=== Animated AL List ===\nContributors: alexdtn\nStable tag: " + version + "\n", "text/plain")
        elif MODE == "other":
            self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0.6\n", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
