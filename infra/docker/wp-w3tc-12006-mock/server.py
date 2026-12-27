#!/usr/bin/env python3
# WordPress with W3 Total Cache (CVE-2024-12006), replies as a local WordPress gave them with 2.8.1 and 2.8.2.
# Modes (MODE): vuln (2.8.1), patched (2.8.2), readmeonly (2.8.1, admin-post.php refused), other (no plugin),
# catchall (every admin-post request redirects to the extensions page, no readme).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        redirect = [("Location", "http://wp.invalid/wp-admin/admin.php?page=w3tc_extensions")]
        if url.path == "/wp-content/plugins/w3-total-cache/readme.txt" and MODE not in ("other", "catchall"):
            version = "2.8.2" if MODE == "patched" else "2.8.1"
            return self._send(200, "=== W3 Total Cache ===\nContributors: boldgrid\nStable tag: " + version + "\n", "text/plain")
        if url.path == "/wp-admin/admin-post.php" and MODE != "other":
            if MODE == "catchall":
                return self._send(302, headers=redirect)
            if MODE == "vuln" and "checked[]" in parse_qs(url.query):
                return self._send(302, headers=redirect)
            return self._send(400)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
