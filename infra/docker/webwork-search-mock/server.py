#!/usr/bin/env python3
"""Search engine page on Google Programmable Search with an engine selection (CVE-2025-40642).

WEBWORK_MODE=vuln          q and engine are written raw
WEBWORK_MODE=vuln_engine   only engine is written raw
WEBWORK_MODE=patched       both are escaped
WEBWORK_MODE=script        q and engine are only copied into a script string, quote escaped
WEBWORK_MODE=other         a site whose /search reflects q raw without Programmable Search
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBWORK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        args = parse_qs(url.query)
        if url.path != "/search":
            return self._send(404, "<!DOCTYPE html><html><body>Not found</body></html>")
        q = args.get("q", [""])[0]
        engine = args.get("engine", ["web"])[0]
        if MODE == "other":
            return self._send(200, f"<!DOCTYPE html><html><body>Results for {q} <a href='/search?engine=a'>a</a></body></html>")
        if MODE == "script":
            return self._send(200, (
                '<!DOCTYPE html><html><head><script async src="https://cse.google.com/cse.js?cx=0:lab"></script></head><body>'
                f'<script>var q={json.dumps(q)};var e={json.dumps(engine)};</script>'
                '<a href="/search?q=noctis&amp;engine=images">Images</a></body></html>'))
        if MODE != "vuln":
            q = html.escape(q)
        if MODE not in ("vuln", "vuln_engine"):
            engine = html.escape(engine)
        return self._send(200, (
            "<!DOCTYPE html>\n<html><head><title>Search</title>"
            '<script async src="https://cse.google.com/cse.js?cx=000000000000000000000:lab"></script></head><body>'
            f'<form action="/search"><input name="q" value="{q}"><input type="hidden" name="engine" value="{engine}"></form>'
            '<nav><a href="/search?q=noctis&engine=images">Images</a></nav><div class="gcse-searchresults-only"></div></body></html>'))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
