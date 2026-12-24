#!/usr/bin/env python3
"""Screen SFT DAB userManager API, used to identify the transmitter (CVE-2023-53969).

MOCK_MODE: catchall (every .cgx name answers the same object)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SFTDAB_PSWD_MODE", "patched")
ALT = os.environ.get("MOCK_MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    USERS = json.dumps({"ssbtType": "userManager", "ssbtIdx": 0, "ssbtObj": {"admin": False, "users": [
        {"user": "guest1", "type": "GUEST", "connected": False, "info": None}]}})

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/system/api/userManager.cgx" or (ALT == "catchall" and path.endswith(".cgx")):
            if MODE == "vuln" or ALT == "catchall":
                return self._send(200, self.USERS, "application/json")
            return self._send(401, "Unauthorized")
        self._send(404, "Not found")

    def do_POST(self):
        # The test never writes: a POST is an error in the test.
        self._send(500, "unexpected POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
