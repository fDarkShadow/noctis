#!/usr/bin/env python3
"""wpForo mock for CVE-2025-66070 (wpforo_get_revision).
Modes (WPFORO_REVISION_MODE): vuln, patched, noroute (vulnerable release, the route does not answer),
catchall (fixed readme, the vulnerable reply to every POST), other (not WordPress), forum (vulnerable, forum page at /forum/)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WPFORO_REVISION_MODE", "patched")
FORUM = "/community/"
if MODE == "forum":
    MODE, FORUM = "vuln", "/forum/"
VERSION = "2.4.11" if MODE in ("patched", "catchall") else "2.4.10"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path == "/wp-content/plugins/wpforo/readme.txt":
            self._send(200, "=== wpForo Forum ===\nStable tag: %s\n" % VERSION, "text/plain")
        elif MODE in ("vuln", "patched", "catchall") and self.path == FORUM:
            host = self.headers.get("Host", "localhost")
            ajax = "http:\\/\\/%s\\/wp-admin\\/admin-ajax.php?lang=en" % host
            self._send(200, '<script>var wpforo = {"ajax_url":"%s","nonces":{"wpforo_get_revision":"0123456789"}};</script>' % ajax)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        empty = ('{"success":true,"data":{"revisionid":0,"userid":0,"textareaid":"","postid":0,"body":"",'
                 '"created":0,"version":0,"email":"","url":""}}')
        lookup = (self.path == "/wp-admin/admin-ajax.php" and form.get("action") == "wpforo_get_revision"
                  and form.get("_wpfnonce") == "0123456789" and self.headers.get("Referer"))
        if MODE == "catchall":
            self._send(200, empty, "application/json")
        elif lookup and MODE == "vuln":
            self._send(200, empty, "application/json")
        elif lookup and MODE == "patched":
            self._send(200, '{"success":false}', "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
