#!/usr/bin/env python3
"""wProject theme style.css. WPROJECT_MODE: vuln (5.7.9) | patched (5.8.0). WPROJECT_VARIANT=other: another theme."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

VULN = os.environ.get("WPROJECT_MODE", "patched") == "vuln"


class Handler(Base):
    def do_GET(self):
        if urlsplit(self.path).path != "/wp-content/themes/wproject/style.css":
            return self._send(404, "Not found")
        name = "wProject Landing" if os.environ.get("WPROJECT_VARIANT") == "other" else "wProject"
        self._send(200, f"/*\nTheme Name: {name}\nVersion: {'5.7.9' if VULN else '5.8.0'}\n*/\n", "text/css")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
