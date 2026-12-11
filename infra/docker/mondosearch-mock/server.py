#!/usr/bin/env python3
"""MondoSearch MsmMask.exe mock (CVE-2002-1528).

MONDO_MODE:
  vuln     /cgi-bin/MsmMask.exe?mask=X answers the maskfile error naming X
  patched  MsmMask.exe absent (404)
  version  program answers a vulnerable version banner, no maskfile error
  echo     page reflects the query string verbatim without the error (honeypot)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("MONDO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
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
        if u.path.lower() != "/cgi-bin/msmmask.exe" or MODE == "patched":
            return self._send(404, "<h2>Not Found</h2>")
        mask = parse_qs(u.query).get("mask", [""])[0]
        if MODE == "vuln":
            return self._send(200, "<html><body>Failed to read the maskfile D:\\Inetpub\\wwwroot%s</body></html>" % mask.replace("/", "\\"))
        if MODE == "version":
            return self._send(200, "<html><body>MondoSearch for Web Sites 4.4.5100</body></html>")
        return self._send(200, "<html><body>query: %s</body></html>" % self.path)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
