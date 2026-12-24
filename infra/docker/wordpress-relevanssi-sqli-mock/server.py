#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RELEVANSSI4396_MODE", "patched")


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

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/wp-content/plugins/relevanssi/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "Relevanssi - A Better Search"
            version = "4.24.5" if MODE in ("patched", "empty", "premium_old") else "4.24.4"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        if parts.path == "/wp-content/plugins/relevanssi-premium/readme.txt" and MODE.startswith("premium"):
            version = "2.28.0" if MODE == "premium_fixed" else "2.27.5"
            return self._send(200, "=== Relevanssi Premium ===\nStable tag: %s\n" % version)
        if parts.path != "/":
            return self._send(404, "Not found")
        query = parse_qs(parts.query)
        if query.get("feed") == ["rss2"]:
            return self._send(200, "<rss><channel><title>Blog</title><item><title>Hello world!</title></item></channel></rss>", "application/rss+xml")
        if "s" not in query:
            return self._send(200, '<html><body class="home">Blog</body></html>', "text/html")
        kind = "search-results"
        m = re.match(r"^1\) AND 1=2 UNION SELECT 999999999 FROM DUAL WHERE (\d+)=(\d+)#$", query.get("cats", [""])[0])
        # vuln injects the condition; noproof announces the vulnerable release but filters the value.
        if m and MODE == "vuln" and m.group(1) == m.group(2):
            kind = "search-no-results"
        if MODE == "empty":
            kind = "search-no-results"
        self._send(200, '<html><body class="search %s">x</body></html>' % kind, "text/html")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
