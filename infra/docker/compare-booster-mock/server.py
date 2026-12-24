#!/usr/bin/env python3
"""Mock of two WordPress plugins: Compare Products for WooCommerce (CVE-2024-12313) and Booster for
WooCommerce checkout uploads (CVE-2024-13342).

CB_MODE     vuln | patched
CB_VARIANT  "" | catchall (every admin-ajax request answers "4") | no-module (Booster upload module off)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

VULN = os.environ.get("CB_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CB_VARIANT", "")
SESSIONS = {}
README = "=== Booster for WooCommerce ===\nContributors: noctis\nStable tag: %s\n\n== Changelog ==\n"


def compare_total(cookie):
    """PHP unserialize() of a list of integers (3.2.1) or json_decode() (3.2.2)."""
    if VULN:
        if cookie is None:
            return 0
        m = re.fullmatch(r"a:(\d+):\{(i:\d+;i:\d+;)*\}", cookie)
        return int(m.group(1)) if m else 1
    try:
        v = json.loads(cookie or "[]")
    except ValueError:
        return 0
    return len(v) if isinstance(v, list) else 0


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

    def _cookie(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return unquote_plus(v)
        return None

    def do_GET(self):
        if self.path.startswith("/wp-admin/admin-ajax.php?action=woocp_update_total_compare"):
            total = 4 if VARIANT == "catchall" else compare_total(self._cookie("woo_compare_list"))
            return self._send(200, str(total))
        if self.path == "/wp-content/plugins/woocommerce-jetpack/readme.txt":
            return self._send(200, README % ("7.2.4" if VULN else "7.2.5"), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/?pagename=my-account":
            return self._send(404, "Not found")
        sid = self._cookie("PHPSESSID") or ""
        page = "<html><body>%s<h2>Login</h2></body></html>"
        if VARIANT == "no-module":
            return self._send(200, page % "")
        if "wcj_remove_checkout_file_1" in body:
            name = SESSIONS.pop(sid, "")
            return self._send(200, page % ('<div>File "%s" was successfully removed.</div>' % name))
        m = re.search(r'name="wcj_checkout_files_upload_1"; filename="([^"]+)"', body)
        if "wcj_upload_checkout_file_1" not in body or not m:
            return self._send(200, page % "")
        name = m.group(1)
        if not VULN:
            return self._send(200, page % ("<div>File type is not allowed: &#8220;%s&#8221;.</div>" % name))
        SESSIONS[sid] = name
        self._send(200, page % ("<div>File &#8220;%s&#8221; was successfully uploaded.</div>" % name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
