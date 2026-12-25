#!/usr/bin/env python3
"""WordPress with Total Upkeep. Modes: vuln (1.14.9), patched (1.14.10), version (readme only), other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("UPKEEP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        base = "/wp-content/plugins/boldgrid-backup"
        if path == base + "/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            tag = "1.14.10" if MODE == "patched" else "1.14.9"
            readme = "=== Total Upkeep - WordPress Backup Plugin plus Restore & Migrate by BoldGrid ===\nStable tag: {}\n"
            return self._send(200, readme.format(tag), "text/plain")
        if path == base + "/cli/env-info.php":
            if MODE == "vuln":
                return self._send(200, '{"gateway_interface":"CGI/1.1","http_host":"shop","php_sapi_name":"apache2handler","php_uname":"Linux","uid":33}')
            if MODE == "patched":
                return self._send(403, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
