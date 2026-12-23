#!/usr/bin/env python3
"""Total Upkeep (boldgrid-backup) mock for CVE-2026-66708.

vuln     cli/env-info.php answers the secret shipped with release 1.17.2 (BGB_SECRET overrides it)
patched  cli/env-info.php refuses every secret, as 1.17.3 does once the shipped file is gone
BGB_MODE=catchall  env-info.php answers any secret (a catch-all server, must not be reported)
BGB_README  version announced by readme.txt (default 1.17.2 in vuln, 1.17.4 in patched)
BGB_PREFIX  directory WordPress lives under
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BGB_MODE", "patched")
SECRET = os.environ.get("BGB_SECRET", "00f74d2ccd559851e25eb4185b0b85b9")
README = os.environ.get("BGB_README", "1.17.2" if MODE == "vuln" else "1.17.4")
BASE = os.environ.get("BGB_PREFIX", "") + "/wp-content/plugins/boldgrid-backup"
ENV = b'{"gateway_interface":"CGI/1.1","http_host":"example","php_sapi_name":"fpm-fcgi","php_uname":"Linux mock","php_version":"8.2.0","server_software":"Apache"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == BASE + "/cli/env-info.php":
            secret = parse_qs(url.query).get("secret", [""])[0]
            if MODE == "catchall" or (MODE == "vuln" and secret == SECRET):
                self._send(200, ENV, "text/html")
            else:
                self._send(403, b"")
        elif url.path == BASE + "/readme.txt":
            body = "=== Total Upkeep - WordPress Backup Plugin ===\nStable tag: %s\n" % README
            self._send(200, body.encode())
        else:
            self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
