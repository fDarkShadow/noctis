#!/usr/bin/env python3
"""S40 CMS search XSS mock. S40_MODE: vuln (gsearchfield printed raw, under /cms), patched (HTML-escaped),
echo (every posted value printed raw -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl
from mocklib import serve

MODE = os.environ.get("S40_MODE", "patched")
FOOT = "<p>Powered by S40 CMS</p>"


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
        if self.path.split("?")[0] != "/cms/index.php":
            return self._send(404, "Not found")
        self._send(200, "<html><body>home" + FOOT + "</body></html>")

    def do_POST(self):
        if self.path.split("?")[0] != "/cms/index.php":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length", "0"))
        q = dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True))
        val = q.get("gsearchfield", "")
        if MODE == "echo":
            val = "".join(q.values())
        elif MODE == "patched":
            val = escape(val)
        self._send(200, "<html><body><p>Search: %s</p>%s</body></html>" % (val, FOOT))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
