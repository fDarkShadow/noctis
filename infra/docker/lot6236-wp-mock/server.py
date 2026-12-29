#!/usr/bin/env python3
"""WordPress mock of lot 6236: Captcha.eu readme and the Ultimate Member registration form.

MOCK_MODE is vuln (1.0.60, reflects), patched (1.0.61, escapes), hardened (1.0.60 readme, no reflection) or other.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/captcha-eu/readme.txt":
            if MODE == "other":
                self._send(200, "=== Some Other Plugin ===\nStable tag: 0.1\n", "text/plain")
            else:
                version = "1.0.61" if MODE == "patched" else "1.0.60"
                self._send(200, f"=== Captcha.eu ===\nContributors: captchaeu\nStable tag: {version}\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if urlsplit(self.path).path != "/register/":
            self._send(404, "Not found")
            return
        page = "<form class='um-form'><div class='cpt-um-holder'></div>"
        error = parse_qs(raw).get("cpt_error", [""])[0]
        if error and MODE in ("vuln", "patched"):
            shown = error if MODE == "vuln" else html.escape(error)
            page += ('<div class="um-field-error" ><span class="um-field-arrow"><i class="um-faicon-caret-up"></i></span>'
                     + shown + "</div>")
        self._send(200, page + "</form>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
