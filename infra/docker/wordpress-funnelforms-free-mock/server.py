#!/usr/bin/env python3
"""WordPress mock for Funnelforms Free.

FUNNELFORMS_MODE: vuln (handler present, 3.7.3.2) | patched (handler removed, 3.7.4.1).
MOCK_MODE: (empty) | subdir (WordPress under /blog) | noprobe (AJAX blocked) | noreadme
           | catchall (every request answers {"success":false})
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("FUNNELFORMS_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = "/blog" if MODE == "subdir" else ""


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

    def _route(self, payload=b""):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, '{"success":false}')
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == "/wp-content/plugins/funnelforms-free/readme.txt" and MODE != "noreadme":
            ver = "3.7.3.2" if VULN else "3.7.4.1"
            return self._send(200, "=== Interactive Contact Form and Multi Step Form Builder - Funnelforms Free ===\n"
                                   f"Stable tag: {ver}\n", "text/plain")
        if path == "/wp-admin/admin-ajax.php" and self.command == "POST" and MODE != "noprobe":
            form = parse_qs(payload.decode("latin-1"))
            if VULN and form.get("action") == ["af2_handel_file_remove"] and "attachment_id" not in form:
                return self._send(200, '{"success":false}')
            return self._send(400, "0")
        return self._send(404, "Not found")

    def do_GET(self):
        self._route()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(self.rfile.read(min(length, 65536)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
