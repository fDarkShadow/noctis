#!/usr/bin/env python3
"""IIS 5.0 codebrws.asp sample page mock (CVE-1999-0739).

IIS_MODE:
  vuln     page served, source= shows the source of .asp files
  patched  sample absent (404)
  pageonly page served but source display refused (page-only finding, QoD 70)
  blanket  any source= returns ASP code (honeypot: control catches it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("IIS_MODE", "patched")
PAGE = "/iissamples/sdk/asp/docs/codebrws.asp"
SRC = '<% Dim src\nsrc = Request.QueryString("source")\nfile = Server.MapPath(src)\n%>\n'
FORM = "<html><body><h2>View Active Server Page Source</h2><form><input name=source></form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Microsoft-IIS/5.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path.lower() != PAGE or MODE == "patched":
            return self._send(404, "<h2>HTTP 404 - File not found</h2>")
        src = parse_qs(u.query).get("source", [""])[0].lower()
        if not src:
            return self._send(200, FORM)
        if MODE == "blanket":
            return self._send(200, "<pre>%s</pre>" % html.escape(SRC))
        if MODE == "vuln" and src == PAGE:
            return self._send(200, "<html><body><pre>%s</pre></body></html>" % html.escape(SRC))
        return self._send(200, FORM + "<p>File not found or not allowed.</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
