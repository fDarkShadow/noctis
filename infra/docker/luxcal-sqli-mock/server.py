#!/usr/bin/env python3
"""LuxCal Web Calendar mock. LUX_MODE: vuln (UNION ALL over 27 columns shows column 3 decoded in the event page),
patched (id cast), echo (page prints the raw query string -> hex stays undecoded, no token)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote_plus
from mocklib import serve

MODE = os.environ.get("LUX_MODE", "patched")
HOME = "<html><body><h1>LuxCal Web Calendar</h1></body></html>"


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
        u = urlsplit(self.path)
        if u.path != "/luxcal/index.php":
            return self._send(404, "Not found")
        q = unquote_plus(u.query)
        if "xP=11" not in q:
            return self._send(200, HOME)
        if MODE == "echo":
            return self._send(200, "<html><body>LuxCal Web Calendar %s</body></html>" % q)
        m = re.search(r"union all select 1,2,0x([0-9a-fA-F]+),4,5,", q, re.I)
        if MODE == "vuln" and m and q.rstrip().endswith("27--"):
            tok = bytes.fromhex(m.group(1)).decode("latin-1")
            return self._send(200, "<html><body>LuxCal Web Calendar<table><tr><td>Title:</td><td>%s</td></tr></table></body></html>" % tok)
        self._send(200, "<html><body>LuxCal Web Calendar<table><tr><td>Event</td></tr></table></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
