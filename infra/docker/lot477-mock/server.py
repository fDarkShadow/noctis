#!/usr/bin/env python3
"""Mock for Marmite (CVE-2026-102811) and the AiSOC realtime service (CVE-2026-103055).

LOT_PRODUCT marmite|aisoc, LOT_MODE vuln|patched. LOT_VARIANT: catchall (same answer on any path),
open (aisoc: any ticket accepted), other (another service), console (aisoc: behind the web console, which proxies
/api/v1/realtime/healthz and /sse only). The patched Marmite mode stands for an API that is not exposed: 0.4.3
still serves it to whoever can reach the bind address.
"""
import base64
import hashlib
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")
SECRET = b"aisoc-dev-realtime-ticket-secret-not-for-production"


def signed(token):
    try:
        data, sig = token.rsplit(".", 1)
        want = base64.urlsafe_b64encode(hmac.new(SECRET, data.encode(), hashlib.sha256).digest()).rstrip(b"=")
        claims = json.loads(base64.urlsafe_b64decode(data.split(".")[1] + "=="))
    except (ValueError, IndexError):
        return False
    return (hmac.compare_digest(want.decode(), sig) and claims.get("aud") == "aisoc-realtime"
            and claims.get("exp", 0) > time.time()
            and bool(claims.get("tenant_id")))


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
        url = urlsplit(self.path)
        if PRODUCT == "marmite":
            listing = '{\n  "files": [\n    {"is_dir": true, "path": "content"},\n    {"editable": true, "path": "marmite.yaml"}\n  ]\n}'
            if VARIANT == "catchall" or (VULN and VARIANT != "other" and url.path == "/__marmite__/files"):
                return self._send(200, listing)
        elif PRODUCT == "aisoc":
            if url.path == ("/api/v1/realtime/healthz" if VARIANT == "console" else "/health"):
                service = "other" if VARIANT == "other" else "aisoc-realtime"
                return self._send(503, '{"status":"degraded","service":"%s","clients":0}' % service)
            if url.path == "/sse":
                token = parse_qs(url.query).get("token", [""])[0]
                if VARIANT == "open" or (VULN and signed(token)):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    self.wfile.flush()
                    return
                return self._send(401, '{"error":"unauthorized"}')
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
