#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# BALERO_MODE: vuln (counter cookie printed raw), patched (counter cookie HTML-encoded),
# noprod (reflects raw but is not Balero CMS)
MODE = os.environ.get("BALERO_MODE", "patched")
DIR = os.environ.get("BALERO_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _counter(self):
        for part in self.headers.get("Cookie", "").split("; "):
            if part.startswith("counter="):
                v = part[len("counter="):]
                return v if MODE in ("vuln", "noprod") else html.escape(v, quote=True)
        return "0"

    def do_GET(self):
        if self.path in (DIR + "/", DIR + "/admin"):
            title = "Balero CMS" if MODE != "noprod" else "Other CMS"
            return self._send(200, "<html><body><h1>>" + title + "<</h1></body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(n)
        if self.path == DIR + "/admin":
            return self._send(200, "<html><body><h2>>Login<</h2><div>visits: " + self._counter() + "</div></body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
