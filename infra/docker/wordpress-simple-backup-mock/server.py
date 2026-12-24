#!/usr/bin/env python3
"""WordPress with Simple Backup (CVE-2016-20076).

vuln: any request with download_backup_file reaches the plugin's handler.
patched: the plugin ignores anonymous requests. waf: every request is answered "Access Denied!".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SIMPLE_BACKUP_MODE", "patched")
README = "=== Simple Backup ===\nContributors: MyWebsiteAdvisor\nStable tag: 2.7.11\n"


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
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/simple-backup/readme.txt":
            self._send(200, README)
        elif MODE == "waf":
            self._send(200, "Access Denied!")
        elif MODE == "vuln" and "download_backup_file" in parse_qs(url.query):
            self._send(200, "Access Denied!")
        else:
            self._send(200, "<html><title>My blog</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
