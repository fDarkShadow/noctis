#!/usr/bin/env python3
"""Splunk Web /i18ncatalog Referer header reflected XSS mock (CVE-2014-8301).

SPLUNK_MODE:
  vuln     POST /i18ncatalog prints the Referer header raw in its 405 page
  patched  the Referer value is HTML-encoded and a javascript: value is dropped
  echo     honeypot without the Splunk login page: every path prints a 405 page with the Referer raw
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SPLUNK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page_405(self):
        ref = self.headers.get("Referer", "")
        if MODE == "patched":
            ref = "" if ref.lower().startswith("javascript:") else html.escape(ref)
        link = '<a href="%s">%s</a>' % (ref, ref) if ref else ""
        return ("<html><head><title>405 Method Not Allowed</title></head><body><h1>405 Method Not Allowed</h1>"
                "<p>Specified method is invalid for this resource. %s</p></body></html>" % link)

    def do_GET(self):
        if MODE == "echo":
            self._send(405, self._page_405())
        elif self.path.split("?")[0] == "/account/login":
            self._send(200, "<html><head><title>Login - Splunk</title></head><body>Splunk login</body></html>",
                       {"Set-Cookie": "session_id_8000=0123456789abcdef; Path=/"})
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(n)
        if MODE == "echo" or self.path.split("?")[0] == "/i18ncatalog":
            self._send(405, self._page_405())
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
