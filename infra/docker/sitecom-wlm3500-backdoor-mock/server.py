#!/usr/bin/env python3
"""Sitecom WLM-3500 mock. SCOM_MODE: vuln (the backdoor accounts get /romfile.cfg), patched (backdoor refused),
open (any credentials are accepted -> the random-credential control suppresses)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("SCOM_MODE", "patched")
PW = ("1234567890" * 20)[:128]
BACKDOOR = {"user3:" + PW, ("qwertyuiop" * 20)[:118] + ":" + PW}
ROMFILE = (b"<ROMFILE><Entry0 Active=\"Yes\" Name=\"Sitecom WLM-3500\" USERNAME=\"admin\" PASSWORD=\"s3cret\" /></ROMFILE>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/romfile.cfg":
            return self._send(404, b"Not found")
        auth = self.headers.get("Authorization") or ""
        try:
            cred = base64.b64decode(auth.split(" ", 1)[1]).decode("latin-1") if auth.startswith("Basic ") else ""
        except Exception:
            cred = ""
        if (MODE == "open" and cred) or (MODE == "vuln" and cred in BACKDOOR):
            return self._send(200, ROMFILE)
        self._send(401, b"Unauthorized", [("WWW-Authenticate", 'Basic realm="ADSL Modem"'), ("Set-Cookie", "SESSIONID=abc123; path=/")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
