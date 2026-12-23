#!/usr/bin/env python3
"""WordPress endpoints for the lot 184 tests (CVE-2026-81809, -62071, -89296).

LOT184_TARGET selects the plugin: paytm, fileupload or prolike.
MOCK_VARIANT: other (another plugin), noinject (affected Pro Like Button, injection blocked),
trunk (old release: "Stable tag: trunk", version only in the changelog).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("LOT184_MODE", "patched") == "vuln"
TARGET = os.environ.get("LOT184_TARGET", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")
NONCE = "a1b2c3d4e5"

READMES = {
    "paytm": ("paytm-payments", "Paytm Payment Gateway", "2.8.8", "2.8.9"),
    "fileupload": ("wp-file-upload", "Iptanus File Upload", "5.1.10", "5.2.0"),
    "prolike": ("prolike-button", "Pro Like Button", "1.0.2", "2.0"),
}
INJECTION = re.compile(r"0/\*\*/UNION/\*\*/SELECT\*FROM\(\(SELECT/\*\*/\((\d+)\*(\d+)\)\)a/\*\*/JOIN/\*\*/\(SELECT/\*\*/0\)b\)")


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

    def do_GET(self):
        slug, name, affected, fixed = READMES.get(TARGET, ("-", "-", "0", "0"))
        if VARIANT == "other":
            slug_name = "Some Other Plugin"
        else:
            slug_name = name
        if self.path == f"/wp-content/plugins/{slug}/readme.txt":
            version = affected if VULN else fixed
            if VARIANT == "trunk":
                version = f"trunk\n\n== Changelog ==\n\n= {'4.25.0' if VULN else fixed} =\n* notes"
            self._send(200, f"=== {slug_name} ===\nContributors: x\nStable tag: {version}\n", "text/plain")
            return
        if TARGET == "prolike" and self.path == "/":
            asset = "some-other-plugin" if VARIANT == "other" else slug
            self._send(200, f"<html><script src='/wp-content/plugins/{asset}/assets/js/like_click.js'></script>"
                       f'<script>var myajax = {{"url":"http:\\/\\/localhost\\/wp-admin\\/admin-ajax.php","nonce":"{NONCE}"}};</script></html>')
            return
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if TARGET != "prolike" or VARIANT == "other" or self.path != "/wp-admin/admin-ajax.php" \
                or form.get("action") != "id" or form.get("nonce") != NONCE:
            self._send(400, "0")
            return
        found = INJECTION.fullmatch(form.get("postid", ""))
        if found and VULN and VARIANT != "noinject":
            self._send(200, str(int(found[1]) * int(found[2]) + 1))
        else:
            self._send(200, "1")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
