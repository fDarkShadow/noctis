#!/usr/bin/env python3
"""TestLink attachmentdownload.php mock (CVE-2018-7668).

TESTLINK_MODE:
  vuln             — skipCheck=1 bypasses the session check
  patched          — every request needs a login (redirect)
  patched_catchall — every URL answers with the download headers/page; the
                     control request must catch it
"""
import os
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TESTLINK_MODE", "patched")

LOGIN = "<html><body><form action=\"login.php\">Login Password</form></body></html>"
DL = {"Content-Disposition": 'inline; filename="design-notes.txt"',
      "Content-Description": "Download Data"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if MODE == "patched_catchall":
            self._send(200, "<h1>Downloading attachment</h1>", "text/plain", DL)
        elif u.path == "/lib/attachments/attachmentdownload.php":
            if MODE == "vuln" and q.get("skipCheck") == ["1"] and q.get("id", [""])[0] == "1":
                self._send(200, "internal design notes", "text/plain", DL)
            elif MODE == "vuln" and q.get("skipCheck") == ["1"]:
                self._send(200, "<html><body><h1>Downloading attachment</h1></body></html>")
            else:
                self._send(302, "", extra={"Location": "/login.php"})
        elif u.path in ("/", "/login.php"):
            self._send(200, LOGIN)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
