#!/usr/bin/env python3
"""Joomla! com_xball mock — team_id parameter SQL injection.

XBALL_MODE:
  vuln     team_id is placed in the SQL query: an 18-column UNION SELECT whose 6th column is CONCAT(0x4e4f43544953,A*B)
           shows NOCTIS<A*B> in the page (the product is computed here).
  patched  team_id is cast to an integer: no injected value is ever shown.
  echo     honeypot printing the whole query string on every page (never a computed value).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("XBALL_MODE", "patched")
UNION = re.compile(r"union\s+select\s+0,1,2,3,4,CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\),(?:\d+,){11}17", re.I)
HOME = '<html><head><meta name="generator" content="Joomla! - Open Source Content Management" /></head><body>%s</body></html>'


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
            return self._send(200, HOME % unquote_plus(u.query))
        if u.path != "/index.php":
            return self._send(404, "Not Found")
        q = parse_qs(u.query, keep_blank_values=True)
        extra = ""
        if MODE == "vuln" and q.get("option", [""])[0] == "com_xball" and q.get("controller", [""])[0] == "teams":
            m = UNION.search(q.get("team_id", [""])[0])
            if m:
                extra = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, HOME % ("Team page " + extra))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
