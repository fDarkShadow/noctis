#!/usr/bin/env python3
"""Stop User Enumeration mock under /wordpress. SUE_MODE: vuln (GET author=1 refused, POST author=1 served),
patched (GET and POST refused), echo (plugin file and every other path answer 200 with the same page -> checks fail)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("SUE_MODE", "patched")
BASE = "/wordpress"
ERR = (b"<br />\n<b>Fatal error</b>:  Call to undefined function is_admin() in "
       b"<b>/var/www/wordpress/wp-content/plugins/stop-user-enumeration/stop-user-enumeration.php</b> on line 24<br />\n")
FORBIDDEN = b"<html><head><title>forbidden</title></head><body><h1>>forbidden<</h1></body></html>"
HOME = b"<html><body>Blog home</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, HOME)
        if u.path == BASE + "/wp-content/plugins/stop-user-enumeration/stop-user-enumeration.php":
            return self._send(500, ERR)
        if u.path == BASE + "/index.php":
            if "author" in q:
                return self._send(500, FORBIDDEN)
            return self._send(200, HOME)
        self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        if MODE == "echo":
            return self._send(200, HOME)
        if u.path == BASE + "/index.php":
            if "author" in dict(parse_qsl(body)) and MODE != "vuln":
                return self._send(500, FORBIDDEN)
            return self._send(200, HOME)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
