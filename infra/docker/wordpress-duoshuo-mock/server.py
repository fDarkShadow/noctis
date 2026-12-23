#!/usr/bin/env python3
"""Mock of the Duoshuo WordPress plugin api.php (CVE-2026-14482).

DUOSHUO_MODE=vuln     the signature error echoes the expected signature (real plugin behaviour)
DUOSHUO_MODE=patched  the error reveals nothing and no signature is accepted
DUOSHUO_VARIANT       "inactive" (plugin deactivated), "reject" (echoes a signature but accepts none) or "catchall" (same reply to every request)
DUOSHUO_PREFIX        directory WordPress lives under
"""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlencode

from mocklib import serve

VULN = os.environ.get("DUOSHUO_MODE", "patched") == "vuln"
VARIANT = os.environ.get("DUOSHUO_VARIANT", "")
PATH = os.environ.get("DUOSHUO_PREFIX", "") + "/wp-content/plugins/duoshuo/api.php"
SECRET = b"noctis-mock-secret"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        # PHP's json_encode escapes "/" as "\/"
        data = json.dumps(obj, separators=(",", ":")).replace("/", "\\/").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/javascript; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, {"error": "not found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = dict(parse_qsl(raw, keep_blank_values=True))
        if VARIANT == "catchall":
            return self._send(200, {"code": 18, "errorMessage": "Invalid signature, expect: AAAAAAAAAAAAAAAAAAAAAAAAAAA=. (action=x)"})
        if self.path.split("?")[0] != PATH:
            return self._send(404, {"error": "not found"})
        if VARIANT == "inactive":
            return self._send(200, {"code": 30, "errorMessage": "Duoshuo plugin hasn't been activated."})
        signature = form.pop("signature", None)
        base = urlencode(sorted(form.items()))
        expected = base64.b64encode(hmac.new(SECRET, base.encode(), hashlib.sha1).digest()).decode()
        if signature != expected or VARIANT == "reject":
            message = "Invalid signature."
            if VULN or VARIANT == "reject":
                message = f"Invalid signature, expect: {expected}. ({base})"
            return self._send(200, {"code": 18, "errorMessage": message})
        if not VULN or VARIANT == "reject":
            return self._send(200, {"code": 18, "errorMessage": "Invalid signature."})
        self._send(200, {"code": 10, "errorMessage": "Unknown action."})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
