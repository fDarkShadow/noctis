#!/usr/bin/env python3
"""LifterLMS mock (CVE-2025-52717): plugin readme, student dashboard registration form, voucher lookup.

LIFTERLMS_MODE: vuln (8.0.6, voucher code injectable), patched (8.0.7), closed (8.0.6, registration closed),
catchall (fixed version whose form reply carries both voucher messages), other (not this product),
oldtitle (5.5.0 readme under the former "LMS by LifterLMS" title, no registration form).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LIFTERLMS_MODE", "patched")
VERSION = "8.0.7" if MODE in ("patched", "catchall") else "8.0.6"
NONCE = "a1b2c3d4e5"
REDEEMED = "has already been redeemed the maximum number of times."
FORM = (
    '<form method="post">'
    '<input data-match="password_confirm" id="password" name="password" type="password">'
    '<input id="password_confirm" name="password_confirm" type="password">'
    '<input id="llms_voucher" name="llms_voucher" type="text">'
    f'<input type="hidden" id="_llms_register_person_nonce" name="_llms_register_person_nonce" value="{NONCE}">'
    '<input name="action" type="hidden" value="llms_register_person"></form>'
)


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
        url = urlsplit(self.path)
        if MODE == "other":
            self._send(404, "Not found", "text/plain")
        elif MODE == "oldtitle" and url.path == "/wp-content/plugins/lifterlms/readme.txt":
            self._send(200, "=== LMS by LifterLMS - Online Course, Membership & Learning Management System Plugin for WordPress ===\n"
                       "Stable tag: 5.5.0\n\n== Changelog ==\n\n= v5.5.0 - 2021-09-29 =\n", "text/plain")
        elif url.path == "/wp-content/plugins/lifterlms/readme.txt":
            # the real 8.0.6 and 8.0.7 packages announce the previous release as their stable tag
            stable = "8.0.5" if VERSION == "8.0.6" else "8.0.6"
            self._send(200, "=== LifterLMS - WP LMS for eLearning, Online Courses, & Quizzes ===\n"
                       f"Stable tag: {stable}\n\n== Changelog ==\n\n= v{VERSION} - 2025-04-21 =\n", "text/plain")
        elif parse_qs(url.query).get("pagename") == ["dashboard"]:
            form = "<p>Registration is closed.</p>" if MODE == "closed" else FORM
            self._send(200, f"<!DOCTYPE html><html><body>{form}</body></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        data = {k: v[0] for k, v in parse_qs(body).items()}
        if parse_qs(urlsplit(self.path).query).get("pagename") != ["dashboard"] or data.get("_llms_register_person_nonce") != NONCE:
            self._send(404, "Not found", "text/plain")
            return
        if data.get("password") == data.get("password_confirm"):
            self._send(200, "<p>account created</p>")
            return
        code = data.get("llms_voucher", "")
        if MODE == "catchall":
            message = f"Voucher code {REDEEMED} could not be found."
        elif MODE == "vuln" and "UNION SELECT" in code and code.endswith("c.code='q"):
            message = f"Voucher code {REDEEMED}"
        else:
            message = "Voucher code could not be found."
        self._send(200, f'<ul class="llms-notice llms-error"><li>{message}</li></ul>{FORM}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
