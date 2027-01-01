#!/usr/bin/env python3
"""CryoKey registration page and Highlight and Share email sharing. PRODUCT picks the plugin, VARIANT the shape."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPCH_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "cryokey")
VARIANT = os.environ.get("VARIANT", "")

NONCE = "bdf6fbb35d"


def readme():
    if PRODUCT == "cryokey":
        latest = "2.4" if VULN else "2.5"
        return f"=== CryoKey ===\nStable tag: trunk\n\n== Changelog ==\n\nv{latest}: Change.\n\nv2.3: Change.\n"
    version = "5.2.0" if VULN else "5.3.0"
    return f"=== Highlight and Share \u2013 Social Text and Image Sharing ===\nStable tag: {version}\n"


def register(query):
    email = parse_qs(query).get("ckemail", [""])[0]
    # WordPress adds slashes to request values; the fixed shape also escapes the tag characters.
    email = email.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
    if not VULN:
        email = html.escape(email)
    return ('<html><head><script src="/wp-content/plugins/cryokey/cryokey.js?ver=6.8.1"></script></head><body>'
            f"<script type='text/javascript'>document.getElementById('user_email').value = '{email}';</script></body></html>")


def front():
    if VARIANT == "nobutton":
        return "<html><body>No sharing buttons</body></html>"
    return ('<html><body><div class="has_email has_email_form"><a href="/wp-admin/admin-ajax.php?action=has_email_social_modal'
            f'&#038;permalink=%url%&#038;nonce={NONCE}&#038;text=%prefix%%text%%suffix%&#038;post_id=1&#038;type=%type%">'
            "Email</a></div></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        if VARIANT == "catchall":
            self._send(200, f"<script>var q = '</script>{parts.query}';</script>", "text/html")
        elif parts.path == f"/wp-content/plugins/{PRODUCT}/readme.txt" and VARIANT != "other":
            self._send(200, readme())
        elif PRODUCT == "cryokey" and parts.path == "/wp-login.php" and VARIANT not in ("closed", "other"):
            self._send(200, register(parts.query), "text/html")
        elif PRODUCT == "highlight-and-share" and parts.path == "/" and VARIANT != "other":
            self._send(200, front(), "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = parse_qs(body)
        if (PRODUCT != "highlight-and-share" or VARIANT == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php"
                or form.get("action") != ["has_email_form_submission"] or form.get("formData[nonce]") != [NONCE]):
            self._send(400, "0")
            return
        if not VULN:
            message = "No captcha enabled."
        elif VARIANT == "captcha":
            message = "Turnstile token is required."
        else:
            message = "The Send email address is not a valid email address."
        self._send(200, '{"success":false,"data":{"message":"%s"}}' % message, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
