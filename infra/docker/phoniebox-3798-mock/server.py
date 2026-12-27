#!/usr/bin/env python3
"""Phoniebox playlist API mock (CVE-2024-3798). Modes: vuln, patched, other."""
import html, os, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHONIEBOX_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response_only(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(url.query)
        if url.path == "/rss-mp3.php":
            author = "Somebody" if MODE == "other" else "Phoniebox"
            return self._send(200, "<?xml version='1.0' encoding='UTF-8'?><rss version='2.0'><channel>"
                                   "<itunes:author>%s</itunes:author></channel></rss>" % author, "text/xml")
        if url.path == "/api/playlist/playsinglefile.php":
            name = query.get("file", [""])[0]
            if MODE == "patched":
                name = html.escape(name)
            return self._send(200, "Playing file " + name)
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
