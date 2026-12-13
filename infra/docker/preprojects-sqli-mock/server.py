#!/usr/bin/env python3
"""PreProjects page.php mock. PREPRO_MODE: vuln (a quote in id gives the MySQL error), patched (id cast),
alwayserror (every page.php request prints the error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("PREPRO_MODE", "patched")
HOME = b"<html><body>PreProjects.com <a href='page.php?id=1'>About</a></body></html>"
ERR = (b"<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL "
       b"server version for the right syntax to use near ''' at line 1</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/index.php":
            return self._send(200, HOME)
        if u.path == "/page.php":
            v = (parse_qs(u.query).get("id") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and "'" in v):
                return self._send(200, ERR)
            return self._send(200, b"<html><body>PreProjects.com page</body></html>")
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
