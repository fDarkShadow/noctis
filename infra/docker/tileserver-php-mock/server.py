#!/usr/bin/env python3
# TileServer-php WMTS GetTile error for an unknown layer.
# MOCK_VARIANT: "" | subdir (installed under /tileserver) | echo (another server repeating its query)
# | text (same message served as text/plain).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("TILESERVER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        layer = query.get("layer", [""])[0]
        if VARIANT == "echo":
            return self._send(404, f'Not found: "{layer}"')
        base = "/tileserver" if VARIANT == "subdir" else ""
        if url.path == f"{base}/wmts" and query.get("request") == ["gettile"]:
            if not VULN:
                return self._send(400, "Server: Parameter validation failed.")
            shown = layer
            ct = "text/plain" if VARIANT == "text" else "text/html; charset=UTF-8"
            return self._send(404, f'Server: Unknown or not specified dataset "{shown}"', ct)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
