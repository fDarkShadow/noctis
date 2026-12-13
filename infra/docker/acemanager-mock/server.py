#!/usr/bin/env python3
"""Sierra Wireless AceManager login mock (POST /xml/Connect.xml).

ACEMANAGER_MODE: vuln (users "user" and "viewer" accept the password 12345) |
patched (those logins are refused) | blanket (honeypot: every login answers OK) |
other (not AceManager: 404)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ACEMANAGER_MODE", "patched")
OK = b"<response xmlns='urn:acemanager'><connect status='0' message='OK'/></response>"
BAD = b"<response xmlns='urn:acemanager'><connect status='1' message='Invalid login'/></response>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"Not Found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1")
        if MODE == "other" or self.path != "/xml/Connect.xml":
            self._send(404, b"Not Found", "text/plain")
            return
        user = re.search(r"<login>(.*?)</login>", body, re.S)
        pw = re.search(r"CDATA\[(.*?)\]\]", body, re.S)
        user = user.group(1) if user else ""
        pw = pw.group(1) if pw else ""
        if MODE == "blanket" or (MODE == "vuln" and user in ("user", "viewer") and pw == "12345"):
            self._send(200, OK)
        else:
            self._send(200, BAD)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
