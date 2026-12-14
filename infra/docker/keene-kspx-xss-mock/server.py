#!/usr/bin/env python3
"""Keene Digital Media Server kspx reflected XSS mock.

KEENE_MODE:
  vuln     slideshow.kspx (source), dlasx.kspx (shidx), /igen/ (shidx) and mediashowplay.kspx (pic, idx)
           print the value unescaped
  patched  the values are HTML-escaped
  echo     honeypot: every .kspx path reflects all of its query values
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("KEENE_MODE", "patched")

PARAMS = {
    "/dms/slideshow.kspx": ["source"],
    "/dms/dlasx.kspx": ["shidx"],
    "/igen/": ["shidx"],
    "/dms/mediashowplay.kspx": ["pic", "idx"],
}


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

    @staticmethod
    def _page(values):
        return "<html><body><h1>Digital Media Server</h1><p>%s</p></body></html>" % " ".join(values)

    def do_GET(self):
        u = urlsplit(self.path)
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo" and u.path.endswith(".kspx"):
            return self._send(200, self._page(q.values()))
        names = PARAMS.get(u.path)
        if names is None:
            return self._send(404, "Not found")
        vals = [q.get(n, "") for n in names]
        if MODE != "vuln":
            vals = [html.escape(v, quote=True) for v in vals]
        self._send(200, self._page(vals))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
