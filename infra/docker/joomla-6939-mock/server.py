#!/usr/bin/env python3
"""Joomla! search word invalid-UTF-8 XSS mock (CVE-2015-6939).

JOOMLA6939_MODE:
  vuln     <dir>/index.php prints a searchword that holds an invalid UTF-8 byte unencoded in the search field
           (other search words are HTML-encoded)
  patched  the search word is always HTML-encoded
  echo     honeypot: every path prints every decoded query value unencoded, with the Joomla! generator tag
JOOMLA6939_DIR: Joomla! folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JOOMLA6939_MODE", "patched")
DIR = os.environ.get("JOOMLA6939_DIR", "").rstrip("/")
PAGE = ('<html><head><meta name="generator" content="Joomla! - Open Source Content Management" />'
        "<title>Search</title></head><body>"
        '<form><input name="searchword" type="text" value="%s"></form></body></html>')


def decode(raw):
    """Query values as latin-1 text so that an invalid UTF-8 byte stays visible as one char."""
    return dict(parse_qsl(raw, keep_blank_values=True, encoding="latin-1"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = decode(parts.query)
        if MODE == "echo":
            self._send(200, PAGE % " ".join(params.values()))
            return
        if parts.path.rstrip("/") != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        word = params.get("searchword", "")
        invalid_utf8 = any(0x80 <= ord(c) <= 0xFF for c in word)
        if MODE != "vuln" or not invalid_utf8:
            word = html.escape(word)
        self._send(200, PAGE % word)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
