#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve   # provided by noctis/py-mock-base

# vuln | patched | other | catchall | subdir | blocked | inactive
MODE = os.environ.get("M12160_MODE", "patched")
BASE = "/blog" if MODE == "subdir" else ""
README = BASE + "/wp-content/plugins/wp-registration/readme.txt"
VERSION = "6.7" if MODE == "patched" else "6.6"
TITLE = "=== Another Plugin ===" if MODE == "other" else "=== Simple User Registration ==="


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
        if MODE in ("inactive", "other") or form.get("action") != ["admin_send_message_user"]:
            return self._send(400, "0")
        if MODE == "patched":
            return self._send(400, "0")
        if form.get("wpr_admin_msg"):
            return self._send(500, "the test must not send a message")
        self._send(200, r'''{"status":"error","message":"Please write the message"}''', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
