#!/usr/bin/env python3
# Mock for CVE-2024-12559 (modes: vuln, patched, other).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CLICKDESIGNS_MODE", "patched")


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

    def _form(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(data, keep_blank_values=True).items()}

    def do_GET(self):
        return self._send(200 if urlsplit(self.path).path == "/" else 404, "<html>A blog</html>")

    def do_POST(self):
        form = self._form()
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != "clickdesigns_add_api":
            return self._send(400, "0")
        if MODE == "patched":
            return self._send(200, '{"status":"false","msg":"Security Issue."}')
        # an empty key is rejected without saving anything
        if form.get("key"):
            return self._send(500, "the test must not send a key")
        return self._send(200, '{"status":"false","msg":"Invaild Api Key"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
