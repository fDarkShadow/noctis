#!/usr/bin/env python3
"""WPCasa WordPress mock for CVE-2025-9321.
Modes (WPCASA_MODE): vuln (1.4.1), subdir (vuln under /blog), noapi (1.4.0, query string dropped by a cache),
patched (1.4.2, empty allow-list), catchall (vulnerable readme, every page answers "1"), other (another readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPCASA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path.startswith("/wp-json/"):
            return url.path, url.path[len("/wp-json"):], query
        return url.path, query.get("rest_route", [""])[0], query

    def do_GET(self):
        path, _, query = self._route()
        base = "/blog" if MODE == "subdir" else ""
        home = "<html><head><title>Homes</title></head><body>Listings</body></html>"
        if path == base + "/wp-content/plugins/wpcasa/readme.txt":
            if MODE == "other":
                self._send(200, "=== Other Estates ===\nStable tag: 1.0.0\n", "text/plain")
                return
            version = {"patched": "1.4.2", "noapi": "1.4.0"}.get(MODE, "1.4.1")
            self._send(200, "=== WPCasa ===\nStable tag: %s\n" % version, "text/plain")
        elif path == base + "/":
            api = query.get("wpsight-api", [""])[0]
            if MODE == "catchall":
                self._send(200, "1", "text/html")
            elif not api or MODE in ("noapi", "other"):
                self._send(200, home, "text/html")
            elif MODE == "patched":
                self._send(403, "<p>Endpoint &quot;%s&quot; not allowed.</p>" % "".join(c for c in api if c.isalnum()),
                           "text/html")
            else:
                self._send(200, "1", "text/html")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
