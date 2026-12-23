#!/usr/bin/env python3
"""I Doc View /html/2word (CVE-2023-54422). Nothing is fetched or written.

IDOCVIEW_MODE: vuln (converts for anyone), patched (refuses), other (not I Doc View).
"""
import os
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("IDOCVIEW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            title = "Portal" if MODE == "other" else "I Doc View"
            return self._send(200, f"<title>{title}</title>", "text/html")
        if url.path != "/html/2word" or MODE == "patched":
            return self._send(404, "Not found")
        doc = hashlib.md5(parse_qs(url.query).get("url", [""])[0].encode()).hexdigest() + ".docx"
        self._send(200, "PK", "application/octet-stream", [("Content-Disposition", f"attachment; filename={doc}")])

if __name__ == "__main__":
    serve(Handler, HTTPServer)
