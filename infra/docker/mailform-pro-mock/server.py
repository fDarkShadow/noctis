#!/usr/bin/env python3
"""Mailform Pro CGI coupon add-on mock. MFP_MODE: vuln | patched | disabled | waf."""
import os
import re
from urllib.parse import parse_qsl, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MFP_MODE", "patched")
UNUSABLE = 'callbackCouponCheck(true,"このクーポンコードはご利用になれません。")\n'
JS = "text/javascript; charset=UTF-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = dict(parse_qsl(url.query))
        if url.path != "/contact/mailformpro/mailformpro.cgi" or query.get("addon") != "coupon/coupon.js":
            return self._send(404, "Not found")
        if MODE == "disabled":
            return self._send(200, 'alert("coupon/coupon.js")', JS)
        code = query.get("code", "")
        if MODE == "waf" and "++" in code:
            return self._send(500, "Request blocked")
        if MODE == "patched":
            code = re.sub(r"[^a-zA-Z0-9\-_]", "", code)
        # Perl rejects a quantifier applied to a quantifier beyond '++' (possessive).
        if "+++" in code:
            return self._send(500, "<h1>Internal Server Error</h1>", "text/html")
        self._send(200, UNUSABLE, JS)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
