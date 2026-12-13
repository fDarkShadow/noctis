#!/usr/bin/env python3
"""ZKSoftware "ZK Web Server" mock. ZK_MODE: vuln (administrator/123456 returns the user list), patched (refused),
acceptall (every login returns the user list -> random-password control suppresses), nobrand (Server header is not
ZK Web Server, the default login would work: only the gate stops it)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("ZK_MODE", "patched")
LIST = (b"<html><body><table><tr><td>ID</td><td>Name</td><td>Department Name</td><td>Privilege</td></tr>"
        b"</table></body></html>")
LOGIN = b"<html><body>Login failed</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache" if MODE == "nobrand" else "ZK Web Server"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, LOGIN)

    def do_POST(self):
        if urlsplit(self.path).path != "/csl/check":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        user = (f.get("username") or [""])[0]
        pw = (f.get("userpwd") or [""])[0]
        if MODE == "acceptall" or (MODE in ("vuln", "nobrand") and user == "administrator" and pw == "123456"):
            return self._send(200, LIST)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
