#!/usr/bin/env python3
"""Aardvark Topsites PHP 5.2.1 mock — index.php?a=search q reflected XSS (CVE-2010-4097 / CVE-2009-2302).

AT4097_MODE: vuln (q printed raw inside value="…") | patched (q HTML-encoded).
AT4097_DIR: install folder (default /atsphp, "" = web root).
"""
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("AT4097_MODE", "patched") == "vuln"
DIR = os.environ.get("AT4097_DIR", "/atsphp").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path in (DIR + "/index.php", DIR + "/"):
            q = parse_qs(u.query)
            if q.get("a", [""])[0] == "search":
                v = q.get("q", [""])[0]
                shown = v if VULN_MODE else escape(v)
                self._send(200, '<html><body><form><input type="text" name="q" value="%s" />'
                                '</form>Powered By <a href="http://www.aardvarktopsitesphp.com/">'
                                'Aardvark Topsites PHP</a></body></html>' % shown)
            else:
                self._send(200, '<html><body>Top sites<br>Powered By <a href="http://www.aardvarktopsitesphp.com/">'
                                'Aardvark Topsites PHP</a></body></html>')
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
