#!/usr/bin/env python3
"""Request a Quote emd_delete_file (CVE-2026-14249). RAQ_MODE: vuln | patched | catchall. RAQ_FORM=0 hides the form."""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True).items()}

MODE = os.environ.get("RAQ_MODE", "patched")
VERSION = os.environ.get("RAQ_VERSION", "2.5.6")
README_HIDDEN = os.environ.get("RAQ_NO_README") == "1"
FORM = os.environ.get("RAQ_FORM", "1") == "1"
FORM_PATH = os.environ.get("RAQ_FORM_PATH", "/request-a-quote/")
NONCE = "f3e6f97741"
PREFIX = os.environ.get("RAQ_PREFIX", "")  # WordPress installed under a directory
CREDITS = "<html><head><title>phpinfo</title></head><body><h1>PHP Credits</h1><th>PHP Group</th></body></html>"
FATAL = "<p>There has been a critical error on this website.</p>"
README = "=== Request a Quote Form Plugin - Price Quote Request Management ===\nStable tag: %s\n" % VERSION
AJAX = json.dumps("http://example.test" + PREFIX + "/wp-admin/admin-ajax.php").replace("/", "\\/")  # as wp_localize_script
PAGE = ('<html><script>var emd_form_vars = {"ajax_url":%s,"emd_contact_attachment":{"path":"REQUEST_A_QUOTE_PLUGIN_DIR",'
        '"nonce":"daca52c07c","del_nonce":"%s"}};</script></html>') % (AJAX, NONCE)


class Handler(Base):
    def parse_request(self):
        ok = super().parse_request()
        if ok and PREFIX:
            self.path = self.path[len(PREFIX):] if self.path.startswith(PREFIX + "/") else "/nowhere"
        return ok

    def do_GET(self):
        if self.path == "/wp-content/plugins/request-a-quote/readme.txt" and not README_HIDDEN:
            return self._send(200, README, "text/plain")
        if FORM and self.path == "/?rest_route=/wp/v2/pages&search=quote&per_page=10":
            return self._send(200, '[{"link":"http:\\/\\/example.test%s"}]' % FORM_PATH.replace("/", "\\/"),
                              "application/json")
        if FORM and self.path == FORM_PATH:
            return self._send(200, PAGE)
        self._send(200 if self.path == "/" else 404, "<html>WordPress site</html>")

    def do_POST(self):
        f = self._form()
        if self.path != "/wp-admin/admin-ajax.php" or f.get("action") != "emd_delete_file":
            return self._send(400, "0")
        if MODE == "catchall":
            return self._send(200, CREDITS)
        if f.get("nonce") != NONCE:
            return self._send(200, "Please refresh the page and try again.")
        if MODE != "vuln":
            return self._send(200, "1")
        if f.get("path", "").lower() == "phpcredits":
            return self._send(200, CREDITS + FATAL)
        self._send(500, FATAL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
