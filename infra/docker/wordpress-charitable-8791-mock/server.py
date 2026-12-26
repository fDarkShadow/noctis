#!/usr/bin/env python3
"""Charitable registration form account takeover (CVE-2024-8791), as observed on real 1.8.1.14 / 1.8.1.15.

CHARITABLE_MODE   vuln: a posted ID of a missing account answers "Invalid user ID"; patched: ID ignored
CHARITABLE_NOFORM "1": no registration page
CHARITABLE_OTHER  "1": another site
CHARITABLE_TERMS  "1": another check rejects every submission before the account is handled
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("CHARITABLE_MODE", "patched") == "vuln"
VERSION = "1.8.1.14" if VULN else "1.8.1.15"
NOFORM = os.environ.get("CHARITABLE_NOFORM", "") == "1"
OTHER = os.environ.get("CHARITABLE_OTHER", "") == "1"
TERMS = os.environ.get("CHARITABLE_TERMS", "") == "1"
PAGE = "/join-us/"
FORM = ('<form method="post" id="charitable-registration-form" class="charitable-form">'
        '<input type="hidden" name="charitable_form_id" value="6b2ffdb63a2d9" autocomplete="off" />'
        '<input type="hidden" name="_charitable_user_registration_nonce" value="0d1468c8c8"  /></form>')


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
        if OTHER:
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/charitable/readme.txt":
            return self._send(200, "=== Donation Forms by Charitable ===\nStable tag: %s\n" % VERSION, "text/plain")
        if "rest_route=/wp/v2/pages" in url.query:
            link = "http:\\/\\/example.test" + PAGE.replace("/", "\\/")
            return self._send(200, "[]" if NOFORM else '[{"link":"%s"}]' % link, "application/json")
        if url.path == PAGE and not NOFORM:
            return self._send(200, "<html><body>%s</body></html>" % FORM)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        data = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        if OTHER or NOFORM or self.path != PAGE or data.get("_charitable_user_registration_nonce") != "0d1468c8c8":
            return self.do_GET()
        if TERMS:
            error = "There were problems with your submission."
        elif VULN and "ID" in data:
            error = "Invalid user ID."
        elif len(data.get("user_login", "")) > 60:
            error = "Username may not be longer than 60 characters."
        else:
            return self._send(302, "")
        self._send(200, '<ul class="charitable-notice-errors errors">\n<li>%s</li>\n</ul>%s' % (error, FORM))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
