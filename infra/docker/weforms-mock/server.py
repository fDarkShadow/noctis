#!/usr/bin/env python3
"""weForms mock: readme, a home page linking a form page, and the wpuf_file_del AJAX handler.

WEFORMS_MODE      vuln (1.6.25) | patched (1.6.26)
WEFORMS_BASE      directory WordPress is installed in (default "")
WEFORMS_FORM      "0" publishes no form page
WEFORMS_README    version announced by the readme (default: the mode's), "" hides the readme
WEFORMS_WPUF      "1" the form page also loads WP User Frontend
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("WEFORMS_MODE", "patched") == "vuln"
BASE = os.environ.get("WEFORMS_BASE", "")
VERSION = "1.6.25" if VULN else "1.6.26"
README = os.environ.get("WEFORMS_README", VERSION)
FORM = os.environ.get("WEFORMS_FORM", "1") == "1"
WPUF = os.environ.get("WEFORMS_WPUF", "") == "1"
NONCE = "a1b2c3d4e5"


def form_page():
    wpuf = f"<link href='{BASE}/wp-content/plugins/wp-user-frontend/a.css'>" if WPUF else ""
    # As on a classic theme: the form's hidden fields early, the assets and the nonce past 32 KiB.
    return (
        f"<html><head>{wpuf}</head><body>"
        + '<form class="wpuf-form-add" action="" method="post">'
        + f'<input type="hidden" name="_wp_http_referer" value="{BASE}/?page_id=10">'
        + '<input type="hidden" name="action" value="weforms_frontend_submit"></form>'
        + "<!-- filler -->\n" * 3000
        + f"<link href='{BASE}/wp-content/plugins/weforms/assets/wpuf/css/frontend-forms.css?ver={VERSION}'>"
        + '<script>\nvar wpuf_frontend_upload = {"confirmMsg":"Are you sure?","nonce":"'
        + NONCE
        + '","ajaxurl":"x"};\n</script></body></html>'
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == BASE + "/wp-content/plugins/weforms/readme.txt" and README:
            self._send(200, f"=== weForms - Easy Drag & Drop Contact Form Builder For WordPress ===\nStable tag: {README}\n", "text/plain")
        elif self.path in ("/", BASE + "/"):
            link = f'<a href="{BASE}/?page_id=10">Contact</a>' if FORM else ""
            self._send(200, f"<html><body>{link}</body></html>")
        elif FORM and self.path == BASE + "/?page_id=10":
            self._send(200, form_page())
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if self.path != BASE + "/wp-admin/admin-ajax.php" or form.get("action") != "wpuf_file_del":
            self._send(400, "0")
        elif form.get("nonce") != NONCE:
            self._send(403, "-1")
        else:
            # Nothing is stored: a missing attachment is "success" in 1.6.25 and "error" in 1.6.26.
            self._send(200, "success" if VULN else "error")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
