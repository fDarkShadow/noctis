#!/usr/bin/env python3
import base64
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("EDRYS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
SECRET = b"secret" if VULN else b"a-long-unique-instance-secret"


def signed_with_secret(token):
    try:
        head, payload, sig = token.split(".")
    except ValueError:
        return False
    mac = hmac.new(SECRET, f"{head}.{payload}".encode(), hashlib.sha512).digest()
    return hmac.compare_digest(base64.urlsafe_b64encode(mac).rstrip(b"=").decode(), sig)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/":
            title = "Home - Other" if VARIANT == "other" else "Home - Edrys"
            return self._send(200, f"<html><head><title>{title}</title></head></html>", "text/html")
        if url.path == "/data/canCreateClass":
            token = parse_qs(url.query).get("jwt", [""])[0]
            # "anytoken": accepts whatever token it gets, the control must catch it.
            if signed_with_secret(token) or (VARIANT == "anytoken" and token):
                return self._send(200, "true", "application/json")
            return self._send(401, "Unauthorized")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
