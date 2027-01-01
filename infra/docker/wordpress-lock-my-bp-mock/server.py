#!/usr/bin/env python3
"""WordPress with Lock My BP: 2.1.1 (vuln) runs bplock_register without a nonce, 2.1.2 refuses."""
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("MOCK_VERSION_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = os.environ.get("WP_PREFIX", "")
VERSION = "2.1.1" if VULN else "2.1.2"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=None):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "catchall":
            return self._send(200, '{"success":true,"data":{"message":"ok","register_success":"no"}}')
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/lock-my-bp/readme.txt":
            name = "Another plugin" if MODE == "other_product" else "Wbcom Designs - Private Community for BuddyPress"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, VERSION), "text/plain")
        if method == "POST" and path == "/wp-admin/admin-ajax.php" and form.get("action") == ["bplock_register"]:
            if MODE == "no_proof":
                return self._send(403, "Forbidden", "text/html")
            if MODE == "inactive":
                return self._send(400, "0", "text/html")
            if not VULN:
                return self._send(200, {"success": False, "data": {"message": "Security check failed: Missing nonce."}})
            return self._send(200, {"success": True, "data": {"message": "Please enter a username.", "register_success": "no"}})
        return self._send(404, {"code": "rest_no_route"} if route else "Not found")

    def do_GET(self):
        self._handle("GET", {})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        self._handle("POST", parse_qs(self.rfile.read(size).decode(errors="replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
