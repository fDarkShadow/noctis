#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Outstatic /api/outstatic/user: verifies the ost_token HS256 cookie like the real handler.
import base64
import hashlib
import hmac

MODE = os.environ.get("OUTSTATIC_MODE", "patched")
SECRET = (b"l1f3154n4dv3ntur3st4yS7r0n9s3cr3t" if MODE == "vuln"
          else b"a-long-random-operator-secret-0123456789")


# OUTSTATIC_IRON: a release up to 2.0.9, which reads an @hapi/iron seal made with the fallback secret, not a JWT.
# The mock accepts the exact seal the test sends.
IRON = "Fe26.2**ff9be7ad99b0d428dd2a8b3d90e979eabc6215505e96add8764e89b9f52bd1e3*ThTelzMQe0exTs8b9L9OmA*Qq4thfP6VCTNeptCmpZaQcaJZrYwxrvZ7bijALNMN0ht_DQQC1h1uCjmO9gV9sChVvMj2V8losMRB9Cq4g6wfCY_3XhzTVkZQS6lYJS4mK5iq5U-o9UGvOif867p9OhDolFHAedVtv4IF02wOwZoVGhWy5KIaXpkhCqJEVznJlTK6w9OXp3q7eCbxgLK4hnDak5-b2N22xe_LVhzTgAwRgvcvex0g2oOi85aO141hW2ZlA8wP3WBIEo8ULK4uyar**a1ee3fa5d3dd4bd4b04e7dcb433a8c2ad447e865fcb78ce5b472edfef678adbc*EWZLgWX_135i3D0TluCqiNQ_cZn-rDewErenXDQazTA"


def session(cookie):
    if os.environ.get("OUTSTATIC_IRON"):
        if MODE == "vuln" and cookie == "ost_token=" + IRON:
            return {"user": {"name": "noctis-probe", "login": "noctis-probe-7f3a", "email": "probe@noctis.invalid",
                             "image": ""}, "access_token": "noctis-invalid-token"}
        return None
    for part in (cookie or "").split(";"):
        name, _, token = part.strip().partition("=")
        if name != "ost_token" or token.count(".") != 2:
            continue
        head, payload, sig = token.split(".")
        good = base64.urlsafe_b64encode(
            hmac.new(SECRET, f"{head}.{payload}".encode(), hashlib.sha256).digest()).rstrip(b"=")
        if hmac.compare_digest(good.decode(), sig):
            return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return None


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        if not isinstance(body, bytes):
            body = (body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if os.environ.get("OUTSTATIC_ECHO"):
            return self._send(200, self.headers.get("Cookie", ""), "text/plain")
        if self.path == "/api/outstatic/user":
            return self._send(200, {"session": session(self.headers.get("Cookie"))})
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)

