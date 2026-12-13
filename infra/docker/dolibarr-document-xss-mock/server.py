#!/usr/bin/env python3
"""Dolibarr document.php mock. DOLXSS_MODE: vuln (lang reflected raw) | patched (lang HTML-escaped).
DOLXSS_ECHO=1: honeypot echoing the whole query string on every path. DOLXSS_OTHER=1: no Dolibarr text.
DOLXSS_DIR: install folder (default /dolibarr)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

VULN = os.environ.get("DOLXSS_MODE", "patched") == "vuln"
ECHO = os.environ.get("DOLXSS_ECHO", "") == "1"
OTHER = os.environ.get("DOLXSS_OTHER", "") == "1"
DIR = os.environ.get("DOLXSS_DIR", "/dolibarr")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        raw = unquote(parts.query)
        if ECHO:
            return self._send(200, "<html><body>Dolibarr %s</body></html>" % raw)
        if parts.path == DIR + "/document.php":
            lang = parse_qs(parts.query).get("lang", [""])[0]
            shown = lang if VULN else html.escape(lang)
            name = "Portal" if OTHER else "Dolibarr 3.0.0"
            return self._send(200, "<html><head><title>%s</title></head><body><form><input name=\"lang\" value=\"%s\"></form></body></html>" % (name, shown))
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
