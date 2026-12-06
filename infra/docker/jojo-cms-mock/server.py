#!/usr/bin/env python3
"""Jojo CMS mock — CVE-2013-3082 (forgot-password search reflected XSS).

JOJO_MODE:
  vuln       site root is a Jojo CMS page; POST /forgot-password/ prints the
             "search" field back unescaped.
  patched    same pages, the value is HTML-escaped.
  static     the page always prints the fixed string
             "><script>alert(document.cookie)</script> — marker required.
  reflector  not Jojo: every POST body is echoed raw.
The site is served under /jojo.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JOJO_MODE", "patched")
BASE = "/jojo"
HOME = ('<html><head><meta name="generator" content="Jojo CMS" /></head><body>'
        '<a href="http://www.jojocms.org">Jojo CMS</a></body></html>')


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
        if MODE != "reflector" and urlsplit(self.path).path in (BASE, BASE + "/"):
            self._send(200, HOME)
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if MODE == "reflector":
            return self._send(200, "<html><body>%s</body></html>" % raw)
        if urlsplit(self.path).path != BASE + "/forgot-password/":
            return self._send(404, "Not Found")
        term = parse_qs(raw).get("search", [""])[0]
        if MODE == "patched":
            term = html.escape(term)
        elif MODE == "static":
            term = "x"
        body = ('<html><head><meta name="generator" content="Jojo CMS" /></head><body>'
                '<input type="text" name="search" value="%s" />' % term)
        if MODE == "static":
            body += '<!-- "><script>alert(document.cookie)</script> -->'
        self._send(200, body + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
