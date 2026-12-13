#!/usr/bin/env python3
"""BackupPC index.cgi XSS mock (CVE-2011-3361 / CVE-2011-4923 / CVE-2011-5081).

BACKUPPC_MODE: vuln (the share parameter is printed unencoded) | patched (HTML-encoded) |
echo (honeypot: every path prints every query value unencoded, no BackupPC page)
BACKUPPC_DIR: install directory, default "/backuppc"; other paths answer 404
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BACKUPPC_MODE", "patched")
DIR = os.environ.get("BACKUPPC_DIR", "/backuppc").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/index.cgi":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        share = params.get("share", "")
        if MODE != "vuln":
            share = html.escape(share)
        self._send(200, "<html><head><title>BackupPC: Host localhost</title></head><body>"
                        "<h1>BackupPC</h1><p>Restore: share %s</p></body></html>" % share)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
