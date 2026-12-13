#!/usr/bin/env python3
"""Mock for BLOB Blog System < 1.2 bpost.php (CVE-2009-3594).

bpost.php writes the postid parameter back into the page without
HTML-encoding it (cross-site scripting).

Modes (BLOBBLOG_MODE):
  vuln     1.1: postid written back raw.
  echo     1.1 look-alike behind a reflector: postid raw on bpost.php
           AND every other path also echoes the query (TN: witness).
  patched  1.2: postid HTML-encoded.
BLOBBLOG_DIR (default /blog): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BLOBBLOG_MODE", "patched")
BASE = os.environ.get("BLOBBLOG_DIR", "/blog").rstrip("/")
FOOTER = "<hr><center>Powered by BLOB Blog System</center></body></html>\n"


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
        if u.path == BASE + "/bpost.php":
            pid = q.get("postid", [""])[0]
            shown = pid if MODE in ("vuln", "echo") else html.escape(pid)
            self._send(200, "<html><body><h1>BLOB Blog System</h1>"
                       f"<p>Post {shown} not found.</p>" + FOOTER)
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
