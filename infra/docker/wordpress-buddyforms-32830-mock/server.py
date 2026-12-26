#!/usr/bin/env python3
"""BuddyForms mock for CVE-2024-32830: vuln opens the path given in url, patched dies on a local path."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BF_MODE", "patched")


README = ("=== Post Form - Registration Form - Profile Form for User Profiles ===\n"
          "Contributors: themekraft, buddyforms\nStable tag: %s\n")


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

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def do_GET(self):
        if self.path == "/wp-content/plugins/buddyforms/readme.txt":
            return self._send(200, README % ("2.8.8" if MODE == "vuln" else "2.8.9"), "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        f = self._form()
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if f.get("action") == "upload_image_from_url":
            if MODE != "vuln":
                return self._send(500, "<p>There has been a critical error on this website.</p>")
            mime = "image\\/png" if f.get("url") == "images/wordpress-logo.png" else ""
            return self._send(200, '{"status":"FAILED","response":"File type %s is not allowed."}' % mime)
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
