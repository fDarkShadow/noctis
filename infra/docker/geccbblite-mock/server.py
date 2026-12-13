#!/usr/bin/env python3
"""Mock for geccBBlite 0.1 rispondi.php / scrivi.php (CVE-2009-4649).

Both pages write the postatoda parameter back into the page without
HTML-encoding it (cross-site scripting).

Modes (GECCBB_MODE):
  vuln     0.1: postatoda written back raw.
  echo     look-alike behind a reflector: raw on both pages AND every other
           path also echoes the query (TN: witness).
  patched  postatoda HTML-encoded.
GECCBB_DIR (default /geccbblite): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GECCBB_MODE", "patched")
BASE = os.environ.get("GECCBB_DIR", "/geccbblite").rstrip("/")
FOOTER = "<hr><center>geccBBlite 0.1</center></body></html>\n"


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
        if u.path in (BASE + "/rispondi.php", BASE + "/scrivi.php"):
            v = q.get("postatoda", [""])[0]
            shown = v if MODE in ("vuln", "echo") else html.escape(v)
            self._send(200, "<html><body><h1>geccBBlite</h1>"
                       f'<form><input type="hidden" name="postatoda" value="{shown}"></form>'
                       + FOOTER)
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
