#!/usr/bin/env python3
"""WordPress with Copypress Rest API.

COPYPRESS_MODE  vuln    — accepts a token signed with the key shipped in 1.1 / 1.2
                patched — 1.3: the key is the site's own, that token is refused
                open    — answers the post type list to any request"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("COPYPRESS_MODE", "patched")
import base64
import hashlib
import hmac

SHIPPED_KEY = b"826657a98e396172f8aed51d110d529d"
TYPES = '[{"name":"post","label":"Posts"},{"name":"page","label":"Pages"}]'
REFUSED = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def signed_with(self, key):
        parts = self.headers.get("Authorization", "").removeprefix("Bearer ").split(".")
        if len(parts) != 3:
            return False
        mac = hmac.new(key, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
        return hmac.compare_digest(base64.urlsafe_b64encode(mac).rstrip(b"=").decode(), parts[2])

    def do_GET(self):
        if self.path != "/?rest_route=/copypress-api/v1/post-types":
            self._send(404, "Not found", "text/plain")
        elif MODE == "open" or (MODE == "vuln" and self.signed_with(SHIPPED_KEY)):
            self._send(200, TYPES)
        else:
            self._send(401, REFUSED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
