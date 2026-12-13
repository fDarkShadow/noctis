#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# SYNDEO_MODE: vuln (speed written raw), patched (escaped), echo (every parameter written raw)
MODE = os.environ.get("SYNDEO_MODE", "patched")
DIR = os.environ.get("SYNDEO_DIR", "").rstrip("/")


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
        if u.path != DIR + "/starnet/addons/scroll_page.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        speed = (q.get("speed") or ["5"])[0]
        extra = "".join(v for vs in q.values() for v in vs) if MODE == "echo" else ""
        if MODE not in ("vuln", "echo"):
            speed = escape(speed)
        self._send(200, "<html><head><script>var speed=%s;</script></head><body>scroll %s</body></html>" % (speed, extra))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
