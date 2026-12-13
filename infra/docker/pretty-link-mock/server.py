#!/usr/bin/env python3
"""Mock for the WordPress Pretty Link plugin pretty-bar.php url XSS.

pretty-bar.php writes the url parameter back into the page without
HTML-encoding it (cross-site scripting).

Modes (PLINK_MODE):
  vuln     vuln: url written back raw.
  echo     look-alike behind a reflector: url raw on pretty-bar.php
           AND every other path also echoes the query (TN: witness).
  patched  patched: url HTML-encoded.
PLINK_DIR (default web root): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PLINK_MODE", "patched")
BASE = os.environ.get("PLINK_DIR", "").rstrip("/")
FOOTER = "<hr><center>Powered by Pretty Link for WordPress</center></body></html>\n"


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
        if u.path == BASE + "/wp-content/plugins/pretty-link/pretty-bar.php":
            pid = q.get("url", [""])[0]
            shown = pid if MODE in ("vuln", "echo") else html.escape(pid)
            self._send(200, "<html><body><h1>Pretty Link for WordPress</h1>"
                       f"<p>Pretty Bar {shown}</p>" + FOOTER)
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
