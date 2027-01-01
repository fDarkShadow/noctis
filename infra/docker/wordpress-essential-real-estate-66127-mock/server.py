#!/usr/bin/env python3
"""Essential Real Estate readme and print action, as observed on 5.3.4 and 5.3.5 in a local WordPress.

ERE_MODE: vuln (5.3.4) | patched (5.3.5) | backport (5.3.4 readme, fixed action) | other (another plugin) |
          catchall (same page for every admin-ajax action)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("ERE_MODE", "patched")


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
        if self.path == "/wp-content/plugins/essential-real-estate/readme.txt":
            title = "Another Plugin" if MODE == "other" else "Essential Real Estate"
            version = "5.3.5" if MODE == "patched" else "5.3.4"
            return self._send(200, "=== %s ===\nContributors: mock\nStable tag: %s\n" % (title, version), "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        action = parse_qs(self.rfile.read(length).decode(errors="replace")).get("action", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "catchall":
            return self._send(200, "Posts ineligible to print!")
        if action == "property_print_ajax":
            return self._send(200, "Posts ineligible to print!" if MODE in ("vuln", "other") else "")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
