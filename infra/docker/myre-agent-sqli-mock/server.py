#!/usr/bin/env python3
"""MYRE agent URL SQL injection mock (MySQL syntax error text, nothing is queried).

MYRE_SQLI_MODE:
  vuln     /realestate/agent/<id>.html with a quote in the id returns the MySQL syntax error
  patched  the id is escaped: the page renders normally
  echo     honeypot: every request returns the error text
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MYRE_SQLI_MODE", "patched")
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near at line 1"
OK = "<html><body>Agent profile</body></html>"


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
        raw = self.requestline.split(" ")[1]
        if raw == "/realestate/index.php":
            return self._send(200, "<html><body>MYRE Real Estate Software</body></html>")
        m = re.match(r"/realestate/agent/(.*)\.html$", raw)
        if not m:
            return self._send(404, "Not found")
        if MODE == "echo" or (MODE == "vuln" and "'" in m.group(1)):
            return self._send(200, "<html><body>%s</body></html>" % ERR)
        self._send(200, OK)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
