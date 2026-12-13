#!/usr/bin/env python3
"""WoltLab Burning Board wcf/acp/dereferrer.php mock (no CVE).

GET <dir>/wcf/acp/dereferrer.php?url=<value>   (dir: "", /forum, /board)

BBDR_MODE
  vuln     the url value is written into a link href and text unescaped
  patched  the url value is HTML-escaped and non-http schemes are dropped
  echo     honeypot: every path returns the unescaped link
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BBDR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        for b in ("/forum", "/board"):
            if path.startswith(b + "/"):
                path = path[len(b):]
        url = (parse_qs(u.query).get("url") or [""])[0]
        if MODE == "echo" or (path == "/wcf/acp/dereferrer.php" and MODE == "vuln"):
            return self._send(200, f"<html><body>Redirecting to <a href='{url}'>{url}</a></body></html>")
        if path == "/wcf/acp/dereferrer.php":
            return self._send(200, f"<html><body>Blocked: {html.escape(url)}</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
