#!/usr/bin/env python3
"""WordPress + MailerLite Signup forms mock for CVE-2024-2797.

ML_MODE: vuln (1.7.6, unprotected handler) | asset (1.7.6 seen only through its stylesheet) | guarded (1.7.6 readme,
         handler rejects) | old (1.6.13, no handler) | catchall (1.7.6 readme, every POST 500) | patched (1.7.7)
         | other (another plugin)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("ML_MODE", "patched")
VERSION = {"patched": "1.7.7", "old": "1.6.13"}.get(MODE, "1.7.6")
PLUGIN = "/wp-content/plugins/official-mailerlite-sign-up-forms"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PLUGIN + "/readme.txt" and MODE not in ("asset", "other"):
            return self.send(200, "=== MailerLite - Signup forms (official) ===\nStable tag: %s\n" % VERSION)
        if self.path == "/":
            slug = "/wp-content/plugins/other-forms" if MODE == "other" else PLUGIN
            return self.send(200, "<link href='http://wp.test%s/assets/css/mailerlite_forms.css?ver=%s'>" % (slug, VERSION))
        return self.send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path != "/wp-admin/admin-ajax.php":
            return self.send(404, "Not found")
        if MODE == "catchall":
            return self.send(500, "error")
        if form.get("action") == ["non-admin-role-permissions"]:
            if MODE in ("vuln", "asset"):
                return self.send(500, "<p>There has been a critical error on this website.</p>")
            if MODE in ("patched", "guarded"):
                return self.send(200, '{"success":false,"data":"Invalid permission."}')
        return self.send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
