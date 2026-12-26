#!/usr/bin/env python3
"""D-Link D-View 8 usersByLevel mock (CVE-2024-5296).

DVIEW_MODE  vuln | patched | open (any token accepted) | other
"""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DVIEW_MODE", "patched")
USERS = {"code": 200, "value": [{"userId": "59171d56-e6b4-4789-90ff-a7a27fd48548", "userName": "admin",
                                 "passWord": "bW9jaw==", "privilege": []}], "success": True}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def signed_with(token, key):
    head, _, sig = token.rpartition(".")
    return hmac.compare_digest(b64(hmac.new(key, head.encode(), hashlib.sha256).digest()), sig)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = json.dumps(body, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other" or self.path != "/dview8/api/usersByLevel":
            return self._send(404, {"error": "Not found"})
        token = self.headers.get("Authorization") or ""
        if MODE == "open" or (MODE == "vuln" and signed_with(token, b"D-Link")):
            return self._send(200, USERS)
        self._send(401, {"code": 401, "success": False})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
