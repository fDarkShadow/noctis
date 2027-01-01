#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: 3.5.9 dispatcher; patched: 3.6.0 (no nopriv hook); readme: AJAX filtered, 3.5.9; catchall: [] to everything
MODE = os.environ.get("CHARTIFY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def _readme(self, slug, title, version):
        if urlsplit(self.path).path == "/wp-content/plugins/%s/readme.txt" % slug:
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        else:
            self._send(404, "Not found")

    def do_GET(self):
        self._readme("chart-builder", "Chartify - WordPress Chart Plugin", {"vuln": "3.5.9", "readme": "3.5.9"}.get(MODE, "3.6.0"))

    def do_POST(self):
        form = parse_qs(self._body())
        if MODE == "catchall":
            return self._send(200, "[]")
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != ["ays_chart_admin_ajax"]:
            return self._send(400, "0")
        if MODE == "vuln":
            return self._send(200, "[]" if "function" in form else '{"status":false}')
        if MODE == "readme":
            return self._send(403, "Forbidden")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
