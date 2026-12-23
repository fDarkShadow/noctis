#!/usr/bin/env python3
"""MuseBot admin GET /user/me mock (CVE-2026-119660), gorilla/sessions cookie check.

MUSEBOT_MODE  vuln (signed with the default key) | patched (random key) | anycookie (accepts any cookie)"""
import base64
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MUSEBOT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def signed_by_default_key(self):
        cookie = self.headers.get("Cookie", "")
        if not cookie.startswith("MuseBot-session="):
            return False
        try:
            raw = base64.urlsafe_b64decode(cookie.split("=", 1)[1])
            date, value, mac = raw.split(b"|", 2)
        except ValueError:
            return False
        want = hmac.new(b"muse_bot_session_key", b"MuseBot-session|" + date + b"|" + value, hashlib.sha256)
        return hmac.compare_digest(want.digest(), mac) and b"user_id" in base64.urlsafe_b64decode(value)

    def do_GET(self):
        if self.path != "/user/me":
            self._send(404, "")
            return
        ok = (MODE == "vuln" and self.signed_by_default_key()) or (
            MODE == "anycookie" and "Cookie" in self.headers)
        if ok:
            self._send(200, '{"code":0,"message":"success","data":{"user_id":1,"username":"admin"},"log_id":"m"}')
        else:
            self._send(200, '{"code":210008,"message":"not login","data":null,"log_id":"m"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
