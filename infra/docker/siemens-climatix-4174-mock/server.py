#!/usr/bin/env python3
"""Siemens Climatix BACnet/IP module dumpfile.dll XSS mock (CVE-2015-4174).

CLIMATIX4174_MODE:
  vuln     GET / identifies a Climatix device; /bgi/dumpfile.dll prints the query string unencoded
  patched  same pages, the query string is HTML-encoded
  echo     honeypot: every path (home page included) prints its decoded query string unencoded and the
           home page carries the Climatix marker (the witness must suppress it)
  other    a plain web server: no Climatix marker, dumpfile.dll prints the query unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CLIMATIX4174_MODE", "patched")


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
        parts = urlsplit(self.path)
        query = unquote(parts.query)
        if MODE == "echo":
            self._send(200, "<html><body><title>Climatix</title><h1>>Climatix<</h1>%s</body></html>" % query)
            return
        if parts.path == "/bgi/dumpfile.dll":
            if MODE != "vuln" and MODE != "other":
                query = html.escape(query)
            self._send(200, "<html><body>Error: cannot open %s</body></html>" % query)
            return
        if parts.path == "/":
            if MODE == "other":
                self._send(200, "<html><body><h1>It works</h1></body></html>")
            else:
                self._send(200, "<html><body><table><tr><td>>Climatix<</td></tr></table></body></html>")
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
