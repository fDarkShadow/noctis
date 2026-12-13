#!/usr/bin/env python3
"""Mock for the Search Network index.php query reflected XSS.

Modes (SEARCHNET_MODE):
  vuln     query written back raw.
  echo     look-alike behind a reflector: query raw on index.php AND every
           other path also echoes the query (TN: witness).
  patched  query HTML-encoded.
SEARCHNET_DIR (default /sn): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SEARCHNET_MODE", "patched")
BASE = os.environ.get("SEARCHNET_DIR", "/sn").rstrip("/")
FOOTER = '<hr><a href="http://www.searchnetworkhq.com">Search Network</a></body></html>\n'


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
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == BASE + "/index.php":
            term = q.get("query", [""])[0]
            shown = term if MODE in ("vuln", "echo") else html.escape(term)
            self._send(200, "<html><body><h1>Search Network</h1>"
                       f"<p>Results for {shown}</p>" + FOOTER)
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
