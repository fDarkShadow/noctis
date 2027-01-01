#!/usr/bin/env python3
r"""nginx + PHP-FPM mock for CVE-2019-11043.

Mimics nginx with the vulnerable `fastcgi_split_path_info ^(.+?\.php)(/.*)$;`
config and no try_files: the newline URI /index.php/%0a is handed to PHP-FPM,
which runs index.php (200 + X-Powered-By). vuln = PHP 7.3.10 (affected),
patched = PHP 7.3.11 (fixed release, same nginx config).
PHPFPM_CONFIG=hardened (container_env) adds nginx's
`try_files $fastcgi_script_name =404;` guard: PATH_INFO URIs get nginx's 404,
so even the affected PHP version is not reachable through the bug.
PHPFPM_CONFIG=frontcontroller mimics the common WordPress/Laravel config
(`location / { try_files $uri $uri/ /index.php?$args; }` + `location ~ \.php$`):
a newline path never matches `\.php$`, so every path is routed to index.php
(200) and fastcgi_split_path_info is never involved — not exploitable.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PHPFPM_MODE", "patched") == "vuln"
PHP_VERSION = os.environ.get("PHPFPM_VERSION") or ("7.3.10" if VULN_MODE else "7.3.11")
CONFIG = os.environ.get("PHPFPM_CONFIG", "")
HARDENED = CONFIG == "hardened"
FRONT = CONFIG == "frontcontroller"
NGINX_404 = "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.17.4</center></body></html>\n"

INDEX = "<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>It works</h1></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.17.4"
    sys_version = ""

    def log_message(self, *args): pass

    def version_string(self):
        return self.server_version

    def _send(self, code, body, ct="text/html; charset=UTF-8", php=False):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if php:
            self.send_header("X-Powered-By", "PHP/" + PHP_VERSION)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if FRONT:
            # try_files ... /index.php?$args: everything ends up in index.php
            self._send(200, INDEX, php=True)
            return
        if path in ("/", "/index.php"):
            self._send(200, INDEX, php=True)
        elif ".php/" in path or path.endswith(".php"):
            # location ~ [^/]\.php(/|$) + fastcgi_split_path_info, no try_files:
            # nginx hands the request to PHP-FPM, which walks SCRIPT_FILENAME
            # back to the real script (cgi.fix_pathinfo=1).
            if HARDENED:
                self._send(404, NGINX_404)          # try_files $fastcgi_script_name =404
            elif path.startswith("/index.php/"):
                self._send(200, INDEX, php=True)    # existing script runs
            else:
                # FPM's own answer for a missing primary script
                self._send(404, "File not found.\n", php=True)
        else:
            self._send(404, NGINX_404)

    def do_HEAD(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
