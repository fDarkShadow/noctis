#!/usr/bin/env python3
"""GeoDirectory mock: plugin readme and injection point. MODE: vuln, patched, other, lagging (vulnerable tag, injection blocked)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GEODIR_MODE", "patched")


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
        version = "2.8.154" if MODE == "patched" else "2.8.152"
        if url.path == "/wp-content/plugins/geodirectory/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "GeoDirectory"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        query = parse_qs(url.query)
        if url.path == "/" and query.get("geodir_search") == ["1"]:
            value = query.get("s", [""])[0]
            if "&quot;)" in value:
                self._inject(value)
            return self._send(200, "<html><body>Search results</body></html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
