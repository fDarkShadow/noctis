#!/usr/bin/env python3
"""Avtech VerifyCode.cgi mock. AV_MODE: vuln (admin:admin gets an SSID cookie), patched (never), open (anybody gets one)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("AV_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/cgi-bin/nobody/VerifyCode.cgi":
            body = b"Not found"
            self.send_response(404)
        else:
            body = b"ok"
            acc = u.query[len("account="):] if u.query.startswith("account=") else ""
            try:
                cred = base64.b64decode(acc).decode()
            except Exception:
                cred = ""
            self.send_response(200)
            if MODE == "open" or (MODE == "vuln" and cred == "admin:admin"):
                self.send_header("Set-Cookie", "SSID=YWRtaW4xMjM0NQ==; path=/")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
