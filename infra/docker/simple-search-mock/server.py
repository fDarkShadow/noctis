#!/usr/bin/env python3
"""Mock for Matt's Script Archive Simple Search 1.0 (CVE-2009-4866).

search.html carries the Matt's Script Archive banner and a form posting to
search.cgi, which writes the terms field back without HTML-encoding it.

Modes (SIMPLESEARCH_MODE):
  vuln     terms written back raw.
  echo     look-alike behind a reflector: raw on search.cgi AND every other
           POST path also echoes the body (TN: witness).
  patched  terms HTML-encoded.
SIMPLESEARCH_DIR (default /search): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SIMPLESEARCH_MODE", "patched")
BASE = os.environ.get("SIMPLESEARCH_DIR", "/search").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path == BASE + "/search.html":
            self._send(200, '<html><body><form method="POST" action="search.cgi">'
                       "<input name=terms></form><hr>"
                       "<a href=\"http://www.scriptarchive.com/\">Matt's Script Archive</a>"
                       "</body></html>\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(raw, keep_blank_values=True)
        if u.path == BASE + "/search.cgi":
            t = q.get("terms", [""])[0]
            shown = t if MODE in ("vuln", "echo") else html.escape(t)
            self._send(200, f"<html><body><h1>Search Results</h1><p>Terms: {shown}</p></body></html>\n")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote_plus(raw) + "</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
