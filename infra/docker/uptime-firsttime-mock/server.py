#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# UPTIME_MODE: vuln (firstTimeLogin handled, blank password refused), patched (parameter ignored),
#              always (the message is printed on every request)
MODE = os.environ.get("UPTIME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/index.php":
            q = parse_qs(u.query, keep_blank_values=True)
            if MODE == "always" or (MODE == "vuln" and q.get("firstTimeLogin") == ["True"]):
                return self._send(200, "<html><body>The password cannot be blank</body></html>")
            return self._send(200, "<html><body>up.time login</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
