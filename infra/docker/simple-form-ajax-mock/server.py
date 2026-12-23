#!/usr/bin/env python3
"""SimpleForm (simple-form) registration action, CVE-2026-104748.

SF_MODE: vuln (3.10.0), patched (3.10.1), other (WordPress without the plugin, every
admin-ajax action answers 0), nocheck (plugin asset present, ajax action not registered).
Messages are the ones of the plugin's WordPressAuth::handle_registration().
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SF_MODE", "patched")
NONCE = "0a1b2c3d4e"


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
        if self.path != "/":
            return self._send(404, "Not found")
        page = "<!DOCTYPE html><html><head><title>Blog</title>"
        if MODE != "other":
            page += ('<script src="/wp-content/plugins/simple-form/assets/dist/frontend.js"></script>\n'
                     '<script>\nvar front_end_data = {"admin_ajax":"\\/wp-admin\\/admin-ajax.php",'
                     '"isProActive":"","nonce":"%s","auth_form_ids":[]};\n</script>\n' % NONCE)
        self._send(200, page + "</head><body></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        if self.path != "/wp-admin/admin-ajax.php" or MODE in ("other", "nocheck") \
                or form.get("action") != "simpleform_wp_register":
            return self._send(400, "0")
        if form.get("nonce") != NONCE:
            msg = "Invalid nonce. Security check failed"
        elif MODE == "patched" and form.get("form_id", "0") == "0":
            msg = "Invalid form."
        else:
            msg = "Please enter a username."
        self._send(200, '{"success":false,"data":{"message":"%s"}}' % msg,
                   "application/json; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
