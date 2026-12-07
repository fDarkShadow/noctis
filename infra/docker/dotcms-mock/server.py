#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote
from mocklib import serve   # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("DOTCMS_MODE", "patched") == "vuln"

# Matches the "(SELECT CASE WHEN (<a>=<b>) THEN 1 ELSE -1 END)" subquery the
# categoriesServlet sort payload builds.
LIMIT_CASE_RE = re.compile(
    r"CASE\s+WHEN\s*\(\s*(\d+)\s*=\s*(\d+)\s*\)\s*THEN\s*1\s*ELSE\s*-1\s*END",
    re.IGNORECASE,
)

EMPTY_PAGE = '{"numRows":0,"items":[]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _categories_servlet(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        sort = unquote(qs.get("sort", [""])[0])

        if not VULN_MODE:
            # 3.3.1+ validates the sort column against a fixed whitelist and
            # falls back to the default order for anything else, so the true
            # and false payloads get the exact same reply.
            self._send(200, EMPTY_PAGE)
            return

        m = LIMIT_CASE_RE.search(sort)
        if m and m.group(1) == m.group(2):
            # LIMIT (SELECT CASE WHEN (<true>) THEN 1 ELSE -1 END) -> LIMIT 1,
            # a valid query that returns the normal empty-result page.
            self._send(200, EMPTY_PAGE)
        elif m:
            # LIMIT (SELECT CASE WHEN (<false>) THEN 1 ELSE -1 END) -> LIMIT -1,
            # an invalid LIMIT that makes the underlying query raise; the
            # servlet swallows the exception and writes no body at all.
            self._send(200, "")
        else:
            self._send(200, EMPTY_PAGE)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/categoriesServlet":
            self._categories_servlet()
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
