#!/usr/bin/env python3
"""Ultimate Coming Soon activate_template: vuln (1.0.9), patched (1.1.0), catchall (one reply to everything)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("UCS_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self, method):
        form = ""
        if method == "POST":
            form = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query, keep_blank_values=True)
        if MODE == "catchall":
            return self._send(200, '{"success":false,"data":"Template ID not found"}', "application/json")
        if path == "/wp-admin/admin-ajax.php" and query.get("action") == ["activate_template"]:
            if MODE == "patched":
                reply = "Template ID is missing or nonce verification failed"
            elif "templateId" in query:
                reply = "Template ID not found"
            else:
                reply = "Template ID is missing"
            return self._send(200, '{"success":false,"data":"%s"}' % reply, "application/json; charset=UTF-8")
        return self._send(404, "Not found")

    def do_GET(self): self._route("GET")

    def do_POST(self): self._route("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
