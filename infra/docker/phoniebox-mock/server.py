#!/usr/bin/env python3
"""Phoniebox rss-mp3.php mock (CVE-2025-63951). Modes: vuln, quiet (errors hidden), patched, other."""
import os, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHONIEBOX_MODE", "patched")
AUTHOR = "Somebody" if MODE == "other" else "Phoniebox"
FEED = ("<?xml version='1.0' encoding='UTF-8'?>\n<rss version='2.0'><channel><title>noctis</title>"
        "<itunes:author>%s</itunes:author></channel></rss>" % AUTHOR)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        rss = urllib.parse.parse_qs(url.query).get("rss", [""])[0]
        if url.path != "/rss-mp3.php":
            return self._send(404, "Not found", "text/html")
        if rss.startswith('O:7:"Closure"'):
            if MODE in ("vuln", "other"):
                return self._send(200, "<br />\n<b>Fatal error</b>:  Uncaught Exception: Unserialization of 'Closure' "
                                       "is not allowed in /home/pi/RPi-Jukebox-RFID/htdocs/rss-mp3.php:35\n", "text/html")
            if MODE == "quiet":
                return self._send(500, "", "text/html")
        self._send(200, FEED)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
