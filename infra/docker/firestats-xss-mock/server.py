#!/usr/bin/env python3
"""FireStats edit-parameter XSS mock under /firestats. FIRESTATS_MODE: vuln (raw "edit" written into
php/window-add-excluded-ip.php), patched (HTML-escaped), echo (the raw "edit" of every path is written -> witness
suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("FIRESTATS_MODE", "patched")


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

    def _page(self, query):
        v = (parse_qs(query).get("edit") or [""])[0]
        if MODE == "patched":
            v = escape(v)
        return "<html><body><h1>Add excluded IP</h1><input value=\"x\"> %s</body></html>" % v

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo" and u.path.startswith("/firestats/"):
            return self._send(200, self._page(u.query))
        if u.path != "/firestats/php/window-add-excluded-ip.php":
            return self._send(404, "Not found")
        self._send(200, self._page(u.query))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
