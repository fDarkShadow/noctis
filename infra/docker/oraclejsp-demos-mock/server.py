#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# OJSP_MODE: vuln (connStr printed raw), patched (connStr HTML-encoded), noprod (reflects raw but is not the demo app)
MODE = os.environ.get("OJSP_MODE", "patched")
DIR = os.environ.get("OJSP_DIR", "/ojspdemos").rstrip("/")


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
        if u.path == DIR + "/index.html":
            if MODE == "noprod":
                return self._send(200, "<html><body>Welcome</body></html>")
            return self._send(200, "<html><head><title>OracleJSP Demo</title></head><body>Copyright Oracle Corporation</body></html>")
        if u.path == DIR + "/sql/index.jsp":
            v = parse_qs(u.query).get("connStr", [""])[0]
            if MODE == "patched":
                v = html.escape(v, quote=True)
            return self._send(200, '<html><body><input name="connStr" value="' + v + '"></body></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
