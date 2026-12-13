#!/usr/bin/env python3
"""WordPress Media Library Categories mock — sort.php termid parameter SQL injection.

MLC_MODE:
  vuln     termid is placed in the SQL query: a 24-column UNION ALL SELECT whose 1st column is CONCAT(0x4e4f43544953,A*B)
           shows NOCTIS<A*B> in the page (the product is computed here).
  patched  termid is cast to an integer: no injected value is ever shown.
  echo     honeypot printing the whole query string on every page (never a computed value).
MLC_DIR  install folder, default "" (web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("MLC_MODE", "patched")
DIR = os.environ.get("MLC_DIR", "")
SCRIPT = DIR + "/wp-content/plugins/media-library-categories/sort.php"
UNION = re.compile(r"union\s+all\s+select\s+CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\)(?:,NULL){23}", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body>" + unquote_plus(u.query) + "</body></html>")
        if u.path != SCRIPT:
            return self._send(404, "Not Found")
        extra = ""
        if MODE == "vuln":
            m = UNION.search(parse_qs(u.query, keep_blank_values=True).get("termid", [""])[0])
            if m:
                extra = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body><h1>Sort</h1><table><tr><td>%s</td></tr></table></body></html>" % extra)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
