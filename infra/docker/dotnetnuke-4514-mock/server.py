#!/usr/bin/env python3
"""DotNetNuke Install/InstallWizard.aspx __VIEWSTATE XSS mock (CVE-2010-4514).

DNN4514_MODE:
  vuln     <dir>/Install/InstallWizard.aspx prints "ViewState: <value>" with the raw __VIEWSTATE parameter
  patched  the value is HTML-encoded
  echo     ASP.NET-like honeypot: every path copies the encoded query string into a form action
DNN4514_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DNN4514_MODE", "patched")
DIR = os.environ.get("DNN4514_DIR", "")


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
        if MODE == "echo":
            self._send(200, '<html><body><form action="%s?%s"></form></body></html>'
                       % (html.escape(parts.path), html.escape(parts.query)))
            return
        if parts.path.lower() != (DIR + "/Install/InstallWizard.aspx").lower():
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = dict(parse_qsl(parts.query, keep_blank_values=True)).get("__VIEWSTATE", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<html><body><h2>Install Wizard</h2><p>ViewState: %s</p></body></html>" % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
