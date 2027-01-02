#!/usr/bin/env python3
"""DobryCMS search mock (CVE-2025-4379).

DOBRY_MODE
  vuln     szukaj is written back unescaped
  patched  szukaj is HTML-escaped
  other    same search form and reflection without any DobryCMS mention (product gate)

DOBRY_ACTION  address of the search form on the home page (default /szukaj.html; empty: no form, / searches)
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DOBRY_MODE", "patched")
ACTION = os.environ.get("DOBRY_ACTION", "/szukaj.html")
CREDIT = "" if MODE == "other" else '<footer>Projekt: <a href="https://studiofabryka.pl">Studio Fabryka</a></footer>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if "szukaj" in query and url.path == (ACTION or "/"):
            value = query["szukaj"][0]
            if MODE == "patched":
                value = escape(value)
            return self._send(200, '<html><body><h1>Wyniki</h1><input name="szukaj" value="' + value + '">' + CREDIT + "</body></html>")
        if url.path == "/":
            form = '<form method="get" action="' + ACTION + '"><input type="text" name="szukaj"></form>' if ACTION else ""
            return self._send(200, "<html><body>" + form + CREDIT + "</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
