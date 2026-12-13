#!/usr/bin/env python3
"""PHPmongoDB index.php PATH_INFO reflected XSS mock (no CVE).

PHPMONGODB_MODE
  vuln     /index.php/<suffix> (root, /phpmongodb, /mongodb) reflects the decoded suffix unescaped
  patched  the suffix is HTML-escaped
  echo     honeypot: every path returns a PHPmongoDB-looking page reflecting the decoded path
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPMONGODB_MODE", "patched")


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
    def _page(s):
        return ('<html><head><meta name="generator" content="mongoDB admin"></head><body>'
                '<form action="/index.php/%s"><button>Sign In</button></form>'
                '<a href="http://PHPmongoDB.org">PHPmongoDB.org</a></body></html>' % s)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            return self._send(200, self._page(path))
        p = path
        for b in ("/phpmongodb", "/mongodb"):
            if p.startswith(b + "/"):
                p = p[len(b):]
        if not p.startswith("/index.php/") and p != "/index.php":
            return self._send(404, "Not found")
        suffix = p[len("/index.php/"):]
        self._send(200, self._page(suffix if MODE == "vuln" else html.escape(suffix)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
