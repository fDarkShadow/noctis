#!/usr/bin/env python3
"""WP Photo Album Plus mock: plugin readme and injection point. MODE: vuln, patched, other, lagging (vulnerable tag, injection blocked)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPPA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _inject(self, value):
        m = re.search(r"SLEEP\((\d)\)", value)
        if m and MODE in ("vuln", "other"):
            time.sleep(int(m.group(1)))

    def do_GET(self):
        url = urlsplit(self.path)
        version = "9.1.08.002" if MODE == "patched" else "9.1.07.008"
        if url.path == "/wp-content/plugins/wp-photo-album-plus/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "WP Photo Album Plus"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        value = parse_qs(url.query).get("wppa-album", [""])[0]
        if url.path == "/" and value:
            if "." in value and "')" in value:
                self._inject(value)
            return self._send(200, "<html><body>Albums</body></html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
