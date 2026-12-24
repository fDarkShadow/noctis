#!/usr/bin/env python3
"""404 SEO Redirection (CVE-2016-20071). Modes: vuln (1.0, the sleep is obeyed), latest (1.3, obeyed too),
blocked (1.0 announced, not injectable), patched (1.3 announced, not injectable), other (no plugin)."""
import os
import re
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("SRM20071_MODE", "patched")
SLEEP = re.compile(r"^'\) AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\d+\) AND \('a'='a$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/404-redirection-manager/readme.txt" and MODE != "other":
            later = "\n-- 1.3\n- bug fixing\n" if MODE in ("latest", "patched") else ""
            title = "404 SEO Redirection" if later else "404 Redirection Manager"
            return self._send(200, "=== %s ===\nStable tag: trunk\n\n== Changelog ==\n%s" % (title, later))
        if url.path != "/":
            return self._send(404, "Not found")
        match = SLEEP.search(parse_qs(url.query).get("noctis", [""])[0])
        if MODE in ("vuln", "latest") and match:
            time.sleep(4 * int(match.group(1)))  # the address is used in several queries
        self._send(200, "<html><body>home</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
