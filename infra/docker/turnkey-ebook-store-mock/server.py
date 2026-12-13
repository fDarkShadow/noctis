#!/usr/bin/env python3
"""Turnkey eBook Store index.php?cmd=search mock — keywords reflected.

TEB_MODE: vuln (keywords printed unescaped), patched (keywords HTML-escaped),
  echo (honeypot: every path answers 200 with the raw request target)
TEB_DIR (default "") is the directory the store is served under.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("TEB_MODE", "patched")
DIR = os.environ.get("TEB_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body><pre>GET " + unquote(self.path) + "</pre></body></html>")
        if u.path != DIR + "/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        if q.get("cmd") == ["search"]:
            kw = q.get("keywords", [""])[0]
            shown = kw if MODE == "vuln" else html.escape(kw)
            return self._send(200, '<html><body><form><input value="%s"></form>No results</body></html>' % shown)
        self._send(200, "<html><body>eBook store</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
