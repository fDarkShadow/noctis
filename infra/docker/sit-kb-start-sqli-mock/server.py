#!/usr/bin/env python3
"""SiT! portal/kb.php start SQL injection mock (MySQL syntax error text, nothing is queried).

SIT_KB_MODE:
  vuln     /sit/portal/kb.php with a quote in start returns the MySQL syntax error
  patched  start is validated: the page renders normally
  echo     honeypot: every request returns the error text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SIT_KB_MODE", "patched")
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near at line 1"
OK = "<html><body>Knowledge base</body></html>"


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
        if u.path != "/sit/portal/kb.php":
            return self._send(404, "Not found")
        start = parse_qs(u.query).get("start", ["0"])[0]
        if MODE == "echo" or (MODE == "vuln" and "'" in start):
            return self._send(200, "<html><body>%s</body></html>" % ERR)
        self._send(200, OK)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
