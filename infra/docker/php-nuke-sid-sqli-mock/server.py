#!/usr/bin/env python3
"""PHP-Nuke article.php sid SQL injection mock (no CVE).

PNS_MODE
  vuln      /nuke/article.php?sid=sid=24' prints a PHP warning for the broken query; sid=24 renders the article
  patched   the sid value is cast to an integer: no warning
  catchall  every request prints the warning (the plain-number control must keep it clean)
"""
import os
from urllib.parse import urlsplit, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PNS_MODE", "patched")
WARN = "<br /><b>Warning</b>: mysql_fetch_row(): supplied argument is not a valid MySQL result resource in <b>article.php</b> on line 21<br />"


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
        if MODE == "catchall":
            return self._send(200, "<html>" + WARN + "</html>")
        if u.path == "/nuke/article.php":
            sid = unquote(u.query)
            if MODE == "vuln" and "'" in sid:
                return self._send(200, "<html>" + WARN + "</html>")
            return self._send(200, "<html><body>Article</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
