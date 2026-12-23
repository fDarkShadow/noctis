#!/usr/bin/env python3
"""ProfilePress upgrade handler (admin-ajax.php?action=ppress_connect_process), CVE-2026-66047.

PP_MODE     vuln | patched
PP_VARIANT  "" | token (a connect token is stored) | other (no ProfilePress handler)
PP_PREFIX   optional WordPress sub-directory, e.g. /wordpress
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("PP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("PP_VARIANT", "")
PREFIX = os.environ.get("PP_PREFIX", "")
MSG = ("Oops! We could not automatically install an upgrade. Please download the plugin "
       "from profilepress.com and install it manually.")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if VARIANT == "other" or form.get("action", [""])[0] != "ppress_connect_process":
            return self._send(400, "0", "text/plain")
        url = form.get("file", [""])[0]
        if not form.get("oth", [""])[0] or not url:
            code = "1"
        elif not VULN and not (urlsplit(url).hostname or "").endswith("profilepress.com"):
            code = "invalid_domain"
        else:
            code = "3" if VARIANT == "token" else "2"
        self._send(200, json.dumps({"success": False, "data": {"message": MSG, "code_err": code}}))

    def do_GET(self):
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
