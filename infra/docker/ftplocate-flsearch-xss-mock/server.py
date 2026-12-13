#!/usr/bin/env python3
"""FtpLocate flsearch.pl fsite XSS mock under /ftplocate.

FTPLOCATE_MODE:
  vuln     /ftplocate/flsearch.pl writes the fsite parameter unescaped
  patched  fsite is HTML-escaped
  echo     honeypot: every /ftplocate/ script writes the fsite parameter back (witness suppresses)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FTPLOCATE_MODE", "patched")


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
        if u.path == "/ftplocate/flsummary.pl":
            return self._send(200, "<html><head><title>x</title></head><body><h1>>FtpLocate</h1><p>Ftp Search Engine<</p></body></html>")
        if u.path == "/ftplocate/flsearch.pl" or (MODE == "echo" and u.path.startswith("/ftplocate/")):
            v = (parse_qs(u.query).get("fsite") or [""])[0]
            if MODE == "patched":
                v = html.escape(v, quote=True)
            return self._send(200, "<html><body>Search results for site: %s</body></html>" % v)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
