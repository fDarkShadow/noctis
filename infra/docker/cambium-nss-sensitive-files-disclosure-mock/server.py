#!/usr/bin/env python3
"""Cambium Networks Services Server sensitive files mock.

CNSS_MODE:
  vuln     serves a few installation files (httpd.conf, server.key, php.ini, the SQL seed script) and /logs
  patched  every one of those paths answers 404
  echo     honeypot: every path returns a page holding every marker text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CNSS_MODE", "patched")
FILES = {
    "/httpd.conf": "ServerRoot \"C:/cnss/apache2\"\n",
    "/windows/apache2/conf/server.key": "-----BEGIN PRIVATE KEY-----\nnoctis-not-a-key\n-----END PRIVATE KEY-----\n",
    "/stack/php/php.ini": "; About php.ini ;\n",
    "/scripts/cnss_seed_users.sql": "INSERT INTO users VALUES (1, 'noctis');\n",
    "/logs": "<html><title>Index of /logs</title></html>",
}
ALL = "".join(FILES.values()) + ("PostgreSQL Client Authentication Configuration File PostgreSQL configuration file "
                                  "ServerRoot BEGIN PRIVATE KEY About php.ini Index of /logs INSERT INTO")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, ALL)
        if MODE == "vuln" and p in FILES:
            return self._send(200, FILES[p])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
