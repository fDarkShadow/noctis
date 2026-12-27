#!/usr/bin/env python3
"""CE21 Suite mock of lot 5146 (CVE-2024-10294).

HVP_PATH   when set, only serve that page (HVP_BODY, HVP_CT) under HVP_PREFIX: the readme version hosts
           of CVE-2024-0678, -9345, -38769 and -38783. The rest is for CE21 Suite.
W_MODE     vuln (2.2.0: anonymous settings save reaches the database) or patched (2.3.8: action not registered)
W_PREFIX   directory WordPress lives under (default "")
W_VARIANT  "" default; "blocked" admin-ajax.php is refused to anonymous visitors; "inactive" only the
           plugin's files are served (the action is not registered); "echo" a catch-all echoing every
           request; "newer" a 2.3.1 readme with the handler still open (out of this CVE's range)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("W_MODE", "patched") == "vuln"
PREFIX = os.environ.get("W_PREFIX", "")
VARIANT = os.environ.get("W_VARIANT", "")
PAGE = os.environ.get("HVP_PATH", "")
README = "/wp-content/plugins/ce21-suite/README.txt"
FAILED = '{"success":false,"message":"Something went wrong while saving the data!"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if PAGE:
            if urlsplit(self.path).path == os.environ.get("HVP_PREFIX", "") + PAGE:
                return self._send(200, os.environ.get("HVP_BODY", ""), os.environ.get("HVP_CT", "text/plain"))
            return self._send(404, "Not found")
        if VARIANT == "echo":
            return self._send(200, "You asked for " + unquote(self.path))
        if urlsplit(self.path).path == PREFIX + README:
            version = "2.3.1" if VARIANT == "newer" else "2.2.0" if VULN else "2.3.8"
            return self._send(200, "=== CE21 Suite ===\nStable tag: %s\n" % version, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if VARIANT == "echo":
            return self._send(200, "You sent " + raw)
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if VARIANT == "blocked":
            return self._send(403, "Forbidden")
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        registered = (VULN or VARIANT == "newer") and VARIANT != "inactive"
        if not registered or form.get("action") != "ce21_single_sign_on_save_api_settings":
            return self._send(400, "0")
        if form.get("api_settings_id") != "-1":
            return self._send(500, "the probe must not match or insert a row")
        self._send(200, FAILED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
