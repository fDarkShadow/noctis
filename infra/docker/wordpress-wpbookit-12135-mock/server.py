#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve   # provided by noctis/py-mock-base

# vuln | patched | other | catchall | subdir | blocked | inactive
MODE = os.environ.get("M12135_MODE", "patched")
BASE = "/blog" if MODE == "subdir" else ""
README = BASE + "/wp-content/plugins/wpbookit/README.txt"
VERSION = "1.0.7" if MODE == "patched" else "1.0.6"
TITLE = "=== Another Plugin ===" if MODE == "other" else "=== WPBookit ==="


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        if self.path.split("?")[0] == README:
            return self._send(200, TITLE + "\nContributors: x\nStable tag: " + VERSION + "\n\nText.\n")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        path = self.path.split("?")[0]
        if MODE == "catchall":
            return self.do_GET()
        if path != BASE + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        if MODE in ("inactive", "other") or form.get("action") != ["wpb_ajax_post"] or form.get("route_name") != ["select_booking"]:
            return self._send(400, "0")
        if MODE == "patched":
            return self._send(200, '{"status":false,"message":"Invalid nonce in request"}', "application/json")
        self._send(200, r'''{"success":true,"data":{"specific_dates":[],"html_output":"<div class=\"main\">\ud83d\udcc5<\/div>","tax_values":"Free"}}''', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
