#!/usr/bin/env python3
# Mock of IDI Eikon Governalia /search (CVE-2025-40700), built from the advisory.
# GOVERNALIA_MODE: vuln | lang (search under /es) | patched (escaped, 1274) | other (another application, unescaped)
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("GOVERNALIA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        path = "/es/search" if MODE == "lang" else "/search"
        if url.path != path:
            return self._send(404, "Not found")
        term = q.get("q", "")
        if MODE == "patched":
            term = html.escape(term)
        brand = "Portal" if MODE == "other" else "Governalia"
        self._send(200, '<html><head><title>Search</title></head><body><input name="q" value="%s"><footer>%s</footer></body></html>' % (term, brand))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
