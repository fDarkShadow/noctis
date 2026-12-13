#!/usr/bin/env python3
"""Free PHP Petition Signing Script admin login mock. PETITION_MODE: vuln (the ' or ' 1=1 user name logs in),
patched (login escaped), acceptall (admin menu for any login -> control suppresses), other (not the script)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("PETITION_MODE", "patched")
LOGIN = b"<html><title>Signing System</title><body><form method='post'>username password</form><p>Script by Rediscussed.com</p></body></html>"
ADMIN = (b"<html><title>Signing System</title><body><a href='logout.php'>Log Out</a> "
         b"<a href='add-topic.php'>Add Topic</a><p>Script by Rediscussed.com</p></body></html>")
PATH = "/petition/signing_system-admin/index.php"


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
        if self.path == PATH and MODE != "other":
            return self._send(200, LOGIN)
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        d = parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)
        if self.path != PATH or MODE == "other":
            return self._send(404, b"Not found")
        u = (d.get("username") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and "' or '" in u):
            return self._send(200, ADMIN)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
