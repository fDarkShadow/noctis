#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("BITNAMI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        if ct: self.send_header("Content-Type", ct)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        drupal = MODE == "vuln_drupal"
        secrets = {("drupal" if drupal else "wordpress") + "-password": b"Mock-Admin-Pass-1", "mariadb-password": b"Mock-Db-Pass-2"}
        if self.path == "/":
            if drupal:
                self._send(200, "<html><head><title>Mock site</title></head><body>node</body></html>",
                           headers=[("X-Generator", "Drupal 11 (https://www.drupal.org)")])
            elif MODE == "other":
                self._send(200, "<html><head><title>Static site</title></head><body>hello</body></html>")
            else:
                self._send(200, '<html><head><meta name="generator" content="WordPress 6.8.2" /></head>'
                                '<body><link href="/wp-content/themes/a/style.css"><script src="/wp-includes/js/a.js"></script></body></html>')
            return
        name = self.path[len("/secrets/"):] if self.path.startswith("/secrets/") else ""
        if MODE == "catchall" and name:
            self._send(200, "ok", ct="text/plain")
        elif MODE in ("vuln", "vuln_drupal", "other") and name in secrets:
            self._send(200, secrets[name], ct=None)   # Apache sends no type for an extension-less file
        else:
            self._send(404, "<html>Not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
