#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve
import json

# vuln: release 1.0.6.4 (apply_filters on any tag); patched: 1.1.1 (only woot_* tags).
VULN = os.environ.get("APT_MODE", "patched") == "vuln"
BLOCKED = os.environ.get("APT_BLOCK") == "1"  # admin-ajax refused, readme served
OTHER = os.environ.get("APT_OTHER") == "1"
CATCHALL = os.environ.get("APT_CATCHALL") == "1"  # echoes every request back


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

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}

    def do_GET(self):
        path = urlsplit(self.path).path
        if CATCHALL:
            return self._send(200, "<div class=\"woot-content-in-popup\"><p>" + unquote(self.path) + "</div>")
        if not OTHER and path == "/wp-content/plugins/profit-products-tables-for-woocommerce/readme.txt":
            ver = "1.0.6.4" if VULN else "1.1.1"
            return self._send(200, "=== Active Products Tables for WooCommerce. Professional products tables for WooCommerce store ===\nStable tag: %s\n" % ver, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if CATCHALL:
            return self._send(200, "<div class=\"woot-content-in-popup\"><p>" + form.get("what", "") + "</div>")
        if OTHER or BLOCKED or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(403, "Forbidden")
        if form.get("action") != "woot_get_smth":
            return self._send(400, "0")
        try:
            what = json.loads(form.get("what", ""))
        except ValueError:
            what = {}
        tag = what.get("call_action", "")
        value = what.get("more_data", "")
        res = ""
        if VULN:
            res = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-") if tag == "sanitize_title" else value
        self._send(200, "<div class=\"woot-content-in-popup\"><p>%s</div>" % res)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
