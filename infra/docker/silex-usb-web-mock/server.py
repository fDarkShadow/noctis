#!/usr/bin/env python3
"""Silex USB device server web mock. SLX_MODE: vuln (root with an empty password opens /en/setup/) | patched
(root needs another password) | acceptall (every Basic login opens the menu -> the random-password control
suppresses it) | other (no Device Status page)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("SLX_MODE", "patched")
STATUS = "<html><head><title>Device Status</title></head><body>USB device server</body></html>"
MENU = "<html><body><a href=\"dserv_h.htm\">Server</a> <a href=\"network.htm\">Network</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "other":
            return self._send(404, "Not found")
        if p == "/en/status/devstat.htm":
            return self._send(200, STATUS)
        if p.rstrip("/") == "/en/setup":
            auth = self.headers.get("Authorization") or ""
            try:
                cred = base64.b64decode(auth.split(" ", 1)[1]).decode("latin-1") if auth.startswith("Basic ") else None
            except Exception:
                cred = None
            if cred is not None and (MODE == "acceptall" or (MODE == "vuln" and cred == "root:")):
                return self._send(200, MENU)
            return self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="setup"')])
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
