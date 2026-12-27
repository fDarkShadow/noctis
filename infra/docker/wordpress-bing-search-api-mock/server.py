#!/usr/bin/env python3
"""Mock of the Bing Search API Integration results template: MOCK_MODE vuln (unescaped), patched (HTML-escaped), other (a site without the plugin that echoes)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path != "/" or "s" not in query:
            self._send(200, "<html><title>Lab</title></html>")
            return
        value = query["s"][0]
        if MODE != "vuln":
            value = html.escape(value)
        footer = "" if MODE == "other" else "<p>Powered By Bing</p>"
        self._send(200, f'<h1 class="page-title">Search Results for: {value}</h1>\n<p class="error">No search results found.</p>\n{footer}\n')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
