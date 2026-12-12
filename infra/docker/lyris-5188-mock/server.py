#!/usr/bin/env python3
"""Lyris ListManager doemailpassword.tml EmailAddr XSS mock (CVE-2014-5188).

LYRIS5188_MODE:
  vuln     the "no records" page prints EmailAddr unencoded
  patched  EmailAddr is HTML-encoded
  echo     honeypot: the form pages exist and every posted value is printed unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("LYRIS5188_MODE", "patched")
FORM = "<html><body><h1>Enter your ListManager administrator email address</h1><form></form></body></html>"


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
        if self.path.split("?")[0] == "/emailpassword.tml":
            self._send(200, FORM)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        params = dict(parse_qsl(self.rfile.read(length).decode(), keep_blank_values=True))
        if self.path.split("?")[0] != "/doemailpassword.tml":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body>%s No records were found</body></html>" % " ".join(params.values()))
            return
        addr = params.get("EmailAddr", "")
        if MODE != "vuln":
            addr = html.escape(addr)
        self._send(200, "<html><body><table><tr><td>%s</td></tr></table>No records were found</body></html>" % addr)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
