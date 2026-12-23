#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: 7.16.2; patched: 7.16.4; other: a child style sheet named after another theme.
MODE = os.environ.get("AVADA_MODE", "patched")
CSS = "/*\nTheme Name: %s\nVersion: %s\n*/\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/themes/Avada/style.css":
            name = "Avada Child" if MODE == "other" else "Avada"
            return self._send(200, CSS % (name, "7.16.4" if MODE == "patched" else "7.16.2"), "text/css")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
