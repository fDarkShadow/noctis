#!/usr/bin/env python3
"""Joomla! Payplans extension group_id SQL injection mock.

PAYPLANS_MODE:
  vuln     index.php?option=com_payplans prints a MySQL syntax error echoing a quote and marker in group_id
  patched  group_id is cast to an integer, the page renders normally
  echo     honeypot: every request prints the syntax error
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PAYPLANS_MODE", "patched")
ERR = "<b>Warning</b>: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s'"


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
        q = parse_qs(u.query)
        gid = q.get("group_id", ["4"])[0]
        if MODE == "echo":
            return self._send(200, ERR % "SQL-INJECTION-TEST")
        if u.path != "/index.php" or q.get("option", [""])[0] != "com_payplans":
            return self._send(404, "Not found")
        if MODE == "vuln" and not gid.isdigit():
            return self._send(200, ERR % gid[:40])
        self._send(200, "<html><body>Payplans</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
