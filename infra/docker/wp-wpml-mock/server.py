#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

# vuln: reminder_popup reflects target; patched: login redirect; reflector: echoes any target
MODE = os.environ.get("WPML_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        target = q.get("target", [""])[0]
        popup = q.get("icl_action", [""])[0] == "reminder_popup"
        page = "<html><body><a href=\"%s\">Remind me</a></body></html>" % target
        if u.path == "/wp-admin/admin.php":
            if MODE == "reflector" and target:
                return self._send(200, page)
            if MODE == "vuln" and popup:
                return self._send(200, page)
            return self._send(302, "", extra={"Location": "/wp-login.php"})
        if u.path == "/":
            if MODE == "reflector" and target:
                return self._send(200, page)
            if MODE == "vuln" and popup:
                return self._send(200, page)
            return self._send(200, "<html><body>Hello world</body></html>")
        self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
