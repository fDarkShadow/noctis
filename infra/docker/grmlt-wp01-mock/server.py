#!/usr/bin/env python3
"""WordPress replies for Greek Multi Tool (CVE-2025-30797) and WP01 (CVE-2025-30567).

GW_MODE: vuln | patched | catchall | nofolder (vulnerable, without the wp01-backup folder)
         | refused (folder present, action refused)
GW_PREFIX: directory WordPress is installed in, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("GW_MODE", "patched")
PREFIX = os.environ.get("GW_PREFIX", "")
README = {"vuln": "2.6.2", "nofolder": "2.6.2", "patched": "2.6.3", "refused": "2.6.3"}.get(MODE)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _ajax(self, form):
        path, _, query = self.path.partition("?")
        if path != "/wp-admin/admin-ajax.php":
            return False
        action = (form.get("action") or parse_qs(query).get("action") or [""])[0]
        if MODE in ("vuln", "nofolder") and action == "grmlt_database_301_redirect_deletion_handler":
            self._send(200, "Invalid request")
        elif MODE in ("vuln", "nofolder") and action == "wp01_generate_zip_archive":
            name = "wp-01-" + (form.get("target") or [""])[0]
            self._send(200, '{"url":"\\/wp-content\\/wp01-backup\\/' + name + '.zip"}', "application/json")
        else:
            self._send(400, "0")
        return True

    def _page(self, form):
        if MODE == "catchall":
            if self.path.endswith("/"):
                return self._send(200, "Invalid request")
            if self.command == "GET" and "admin-ajax" not in self.path:
                return self._send(301, "", headers=[("Location", self.path + "/")])
            return self._send(200, "Invalid request")
        if PREFIX:
            if not self.path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            self.path = self.path[len(PREFIX):]
        if self._ajax(form):
            return
        if self.path.startswith("/wp-content/noctis-"):
            # WordPress itself redirects unknown paths to their slash form.
            self._send(301, "", headers=[("Location", self.path + "/"), ("X-Redirect-By", "WordPress")])
        elif self.path == "/wp-content/wp01-backup" and MODE in ("vuln", "refused"):
            self._send(301, "", headers=[("Location", PREFIX + "/wp-content/wp01-backup/")])
        elif self.path == "/wp-content/plugins/wp01/readme.txt" and README:
            self._send(200, "=== WP01 - Speed, Security, SEO consultant ===\nStable tag: %s\n" % README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_GET(self):
        self._page({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._page(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
