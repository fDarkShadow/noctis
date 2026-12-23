#!/usr/bin/env python3
"""Mock of a Laravel application using goodoneuz/pay-uz (CVE-2026-31843).

PAYUZ_MODE: vuln, patched (route removed, 404), auth (redirect to login), catchall (generic
JSON error everywhere). PAYUZ_DIR: prefix in front of /payment.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("PAYUZ_MODE", "patched")


ROOT = os.environ.get("PAYUZ_DIR", "")


def pause(payload):
    """Delay like the database would: by the SLEEP() of an injected payload."""
    m = re.search(r"SLEEP\((\d+)\)", payload)
    if MODE == "slow":
        time.sleep(5)
    elif MODE in ("vuln", "patched_only") and m:
        time.sleep(min(int(m.group(1)), 6))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        base = ROOT + "/payment/api/editable/update"
        if u.path == base and MODE == "vuln":
            key = "File topilmadi!" if "file_name" in q and "content" in q else "pay-uz::strings.request_validate_error"
            return self._send(200, '{"responseStatus":"error","message":"%s"}' % key, "application/json")
        if u.path == base and MODE == "auth":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if MODE == "catchall":
            return self._send(200, '{"responseStatus":"error","message":"invalid request"}', "application/json")
        self._send(404, "<html><title>Not Found</title></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
