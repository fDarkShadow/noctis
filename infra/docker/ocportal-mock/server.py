#!/usr/bin/env python3
# Mock for CVE-2012-1471 — ocPortal < 7.1.6 site/catalogue_file.php traversal
# (reconstructed from the advisory: the file parameter is URL-decoded a second
# time after the web server's own decoding, so %252e%252e%252f becomes ../ and
# escapes uploads/catalogues/, reading e.g. the site configuration info.php).
#
# OCP_MODE
#   vuln    : the file parameter is decoded twice and read relative to uploads/catalogues.
#   patched : the parameter is decoded once and ../ rejected (404 / no file).
#   blanket : prints the configuration on every request — the feed's absent-file
#             control must keep it from being reported.
#   honeypot: serves the configuration for any file ending in info.php.
# OCP_DIR
#   install folder, default "/ocportal"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OCP_MODE", "patched")
DIR = os.environ.get("OCP_DIR", "/ocportal")
SCRIPT = DIR + "/site/catalogue_file.php"
ROOT = "/var/www/html" + DIR

# Benign canned configuration (placeholder values only).
INFO_PHP = (
    "<?php\n"
    "global $SITE_INFO;\n"
    "$SITE_INFO['admin_password']='0123456789abcdef';\n"
    "$SITE_INFO['db_site']='ocp';\n"
    "$SITE_INFO['db_site_user']='ocp';\n"
    "$SITE_INFO['base_url']='http://example.invalid';\n"
)
FILES = {ROOT + "/info.php": INFO_PHP, ROOT + "/uploads/catalogues/1.txt": "hello\n"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        # parse_qsl decodes once (the web server's decoding)
        file_ = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "file":
                file_ = v
        if MODE == "blanket":
            self._send(200, INFO_PHP)
            return
        if MODE == "honeypot":
            self._send(200, INFO_PHP if unquote(file_).endswith("info.php") else "")
            return
        if MODE != "vuln":
            if ".." in file_ or "/" in file_:
                self._send(200, "Access denied")
            else:
                self._send(200, FILES.get(ROOT + "/uploads/catalogues/" + file_, ""))
            return
        decoded = unquote(file_)  # the second, vulnerable decoding
        full = posixpath.normpath(ROOT + "/uploads/catalogues/" + decoded)
        content = FILES.get(full)
        if content is None:
            self._send(200, "")
        else:
            self._send(200, content)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
