#!/usr/bin/env python3
"""XZERES 442SR wind turbine web interface mock — CVE-2015-0985.

GET /details?object=Inverter&id=<x> → turbine data page (VOLTAGE/CURRENT/POWER)
echoing id: raw in vuln mode, HTML-encoded in patched mode. Anything else → 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("XZERES_MODE", "patched") == "vuln"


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
        parts = urlsplit(self.path)
        if parts.path != "/details":
            self._send(404, "Not found")
            return
        q = parse_qs(unquote(parts.query), keep_blank_values=True)
        obj = q.get("object", [""])[0]
        ident = q.get("id", [""])[0]
        if not VULN_MODE:
            obj, ident = html.escape(obj), html.escape(ident)
        self._send(200, "<html><body><h1>442SR %s %s</h1>"
                   "<table><tr><th>VOLTAGE</th><th>CURRENT</th><th>POWER</th></tr>"
                   "<tr><td>230</td><td>4.1</td><td>943</td></tr></table></body></html>" % (obj, ident))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
