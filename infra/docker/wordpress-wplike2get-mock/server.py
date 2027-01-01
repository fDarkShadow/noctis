#!/usr/bin/env python3
"""wpLike2Get (CVE-2025-39439) mock: WordPress admin-ajax and the plugin readme.

WPL_MODE: vuln (action registered for anonymous visitors), readme (AJAX blocked, affected readme),
oldwp (WordPress older than 4.9: unknown actions answer 200 "0"), patched (plugin
inactive: every action answers 400 "0", readme of a later release), catchall (every POST answers the link JSON).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WPL_MODE", "patched")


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
        if self.path == "/wp-content/plugins/wplike2get/readme.txt":
            version = "1.3.0" if MODE in ("patched", "catchall") else "1.2.9"
            self._send(200, '=== wpLike2Get ===\nContributors: drumba\nStable tag: "%s"\n' % version, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        action = form.get("action", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "catchall" or (MODE in ("vuln", "oldwp") and action == "l2g-get-download-link" and form.get("id")):
            self._send(200, '{"link":false}', "application/json")
        else:
            self._send(200 if MODE == "oldwp" else 400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
