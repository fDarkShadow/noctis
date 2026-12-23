#!/usr/bin/env python3
"""vlife /sysUser/currUser behind VerifyTokenFilter, CVE-2026-110612.

VLIFE_MODE: vuln (tokens signed with the built-in key "mrin"), patched (random key),
other (a catch-all API that accepts any token). Replies copy those of a vlife 2.0.1 build.
"""
import base64
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VLIFE_MODE", "patched")
KEY = base64.b64decode("mrin") if MODE == "vuln" else os.urandom(32)
OK = '{"data":null,"code":200,"cost":0,"msg":"ok","requestId":null}'
BAD = ('{"code":9999,"msg":"io.jsonwebtoken.SignatureException: JWT signature does not match '
       'locally computed signature."}')
ANON = ('{"code":9999,"msg":"java.lang.NullPointerException at cn.wwwlike.sys.service.'
        'SysUserService.getUserDetailVo(SysUserService.java:72)"}')


def signed(token):
    try:
        head, payload, sig = token.split(".")
    except ValueError:
        return False
    want = hmac.new(KEY, f"{head}.{payload}".encode(), hashlib.sha256).digest()
    return sig == base64.urlsafe_b64encode(want).rstrip(b"=").decode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, OK)
        if self.path != "/sysUser/currUser":
            return self._send(404, "{}")
        token = self.headers.get("Authorization")
        if not token:
            return self._send(200, ANON)
        self._send(200, OK if signed(token) else BAD)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
