#!/usr/bin/env python3
"""Boonex Dolphin flash/XML.php (chat module, RayzSetMembershipSetting) SQL injection mock (no CVE).

DOL_MODE
  vuln      /flash/XML.php answers a key holding a quote with the database error text; a plain key gets the normal reply
  patched   the key is escaped: the same request gets the normal reply
  catchall  every path prints the database error (the feed's plain-key control must keep it clean)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DOL_MODE", "patched")
ERR = "<html><body>Database access error. Description: DOUBLE value is out of range in 'exp(~((select 1)))'. Error saving setting. status=failed</body></html>"
OK = "<html><body>Error saving setting. failed status=0</body></html>"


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
            return self._send(200, ERR)
        if u.path == "/flash/XML.php":
            key = parse_qs(u.query).get("key", [""])[0]
            if MODE == "vuln" and "'" in key:
                return self._send(200, ERR)
            return self._send(200, OK)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
