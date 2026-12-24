#!/usr/bin/env python3
"""GFI Archiver ArchiverSpaApi (CVE-2025-35940). Modes (GFI_MODE): vuln (tokens signed with the shared key
are accepted), patched (another key), open (answers everything, no authentication at all)."""
import base64
import hashlib
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GFI_MODE", "patched")
SHARED = ('#L_yJh-hWb!D_HkUxv3Hg8?52Bf9+ZuWFM@2xK7bGpT*yzG*jv3RDYW-SHsRMPcu@^3BNN!!VFfwz-c$Za+cS86UAm3FjAjgekF%GEyVRtS-nh^RgqnaLZWtEcVQGPv+')
KEY = SHARED if MODE == "vuln" else "a-key-generated-per-installation"


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def valid(token):
    try:
        head, claims, sig = token.split(".")
        want = hmac.new(KEY.encode(), (head + "." + claims).encode(), hashlib.sha256).digest()
        data = json.loads(unb64(claims))
        return (hmac.compare_digest(want, unb64(sig)) and data["iss"] == "GFI Archiver"
                and data["nbf"] <= time.time() <= data["exp"])
    except (ValueError, KeyError):
        return False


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

    def do_GET(self):
        if self.path != "/ArchiverSpaApi/api/archive/search/saved":
            self._send(404, "Not found", "text/plain")
            return
        auth = self.headers.get("Authorization", "")
        if MODE == "open" or (auth.startswith("Bearer ") and valid(auth[7:])):
            self._send(200, '{"Code":200,"Version":"20240.1126.157.0","Payload":[]}')
        else:
            self._send(401, '{"Message":"Authorization has been denied for this request."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
