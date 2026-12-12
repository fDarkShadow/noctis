#!/usr/bin/env python3
"""Mock for ZeroBlog (ZeroCom computers) <= 1.2a thread.php (CVE-2005-3264).

thread.php reports an unknown thread by writing the threadID parameter back
into the page without HTML-encoding it (cross-site scripting). Every page
ends with "Copyright (C) ZeroCom computers".

Modes (ZEROBLOG_MODE):
  vuln     1.2a: threadID written back raw.
  echo     1.2a look-alike behind a reflector: threadID raw on thread.php
           AND every other path also echoes the query (TN: witness).
  patched  later release: threadID HTML-encoded.
ZEROBLOG_DIR (default /zeroblog): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZEROBLOG_MODE", "patched")
BASE = os.environ.get("ZEROBLOG_DIR", "/zeroblog").rstrip("/")
FOOTER = "<hr><center>Copyright (C) 2005 ZeroCom computers</center></body></html>\n"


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
        if u.path == BASE + "/thread.php":
            tid = q.get("threadID", [""])[0]
            shown = tid if MODE in ("vuln", "echo") else html.escape(tid)
            self._send(200, "<html><body><h1>ZeroBlog</h1>"
                       f"<p>Thread {shown} not found.</p>" + FOOTER)
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
