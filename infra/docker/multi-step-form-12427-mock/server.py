#!/usr/bin/env python3
# Mock for CVE-2024-12427 (modes: vuln, patched, homeform, noform, noform_fixed, other).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MSF_MODE", "patched")


NONCE = "8b8a13ebeb"
README = "=== Multi Step Form ===\nStable tag: %s\n"
FORM = ('<html><div id="multi-step-form" class="fw-wizard" data-wizardid="1"></div>'
        '<script>var msfAjax = {"i18n":{},"ajaxurl":"/wp-admin/admin-ajax.php","nonce":"' + NONCE + '"};</script></html>')
LIST = '[{"link":"http:\\/\\/mock.local\\/contact\\/","content":{"rendered":"<div class=\\"fw-wizard\\"><\\/div>"}}]'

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

    def _form(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(data, keep_blank_values=True).items()}

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "other":
            return self._send(404, "Not found")
        if parts.path == "/wp-content/plugins/multi-step-form/readme.txt":
            fixed = MODE in ("patched", "noform_fixed")
            return self._send(200, README % ("1.7.24" if fixed else "1.7.23"), "text/plain")
        if MODE.startswith("noform"):
            return self._send(200, "<html>A blog</html>") if parts.path == "/" else self._send(404, "Not found")
        if parts.query.startswith("rest_route=/wp/v2/pages"):
            return self._send(200, LIST, "application/json")
        if parts.path == "/contact/":
            return self._send(200, FORM)
        if parts.path == "/":
            return self._send(200, FORM if MODE == "homeform" else "<html>A blog</html>")
        return self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE == "other" or MODE.startswith("noform"):
            return self._send(400, "0")
        if form.get("action") != "fw_upload_file" or form.get("nonce") != NONCE:
            return self._send(400, "0")
        if MODE == "patched":
            return self._send(200, '{"success":false,"data":"This form does not contain a file upload field"}', "application/json")
        return self._send(200, '{"filenames":[],"success":true}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
