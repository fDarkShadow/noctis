#!/usr/bin/env python3
# Mock of the WordPress ProSolution WP Client plugin upload, CVE-2026-2942.
# PROSOL_MODE: vuln (1.9.9) | patched (2.0.11: the .php name is refused) |
#   no-front (1.9.9 without the frontend page) | other (no plugin)
#   no-exec (1.9.9, upload stored but PHP served as source) | refused (1.9.9, upload refused)
# PROSOL_DIR: WordPress URL prefix.
import json
import re
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PROSOL_MODE", "patched")
DIR = os.environ.get("PROSOL_DIR", "")
VERSION = "2.0.11" if MODE == "patched" else "1.9.9"
README = "=== ProSolution WP Client ===\nContributors: ProSolution\nStable tag: %s\n" % VERSION
NONCE = "a1b2c3d4e5"
FRONT = ('<script id="chosen-js-extra">var prosolObj = {"select_options":"Select"};</script>\n'
         '<script id="prosolwpclient-public-js-extra">\nvar prosolObj = {"ajaxurl":"x","nonce":"%s",'
         '"file":"File"};\n</script>') % NONCE
FILES = {}

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def _404(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


class Handler(Base):
    def do_GET(self):
        if MODE == "other" or not self.path.startswith(DIR + "/"):
            return self._404()
        path = self.path[len(DIR):]
        if path == "/wp-content/plugins/prosolution-wp-client/README.txt":
            return self._send(200, README, "text/plain")
        if path == "/prosolwpclientfrontend/" and MODE != "no-front":
            return self._send(200, FRONT)
        upload = "/wp-content/uploads/prosolwpclient/"
        if path.startswith(upload) and path[len(upload):] in FILES:
            return self._send(200, FILES.pop(path[len(upload):]))
        self._404()

    def do_POST(self):
        body = self._body()
        if MODE == "other" or self.path != DIR + "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        if "proSol_fileUploadProcess" not in body or "\r\n\r\n%s\r\n" % NONCE not in body:
            return self._send(403, "-1")
        php = re.search(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", body)
        if MODE in ("patched", "refused") or not php:
            return self._send(200, "0")
        name = os.urandom(5).hex() + ".php"
        if MODE == "no-exec":
            FILES[name] = "<?php %s; @unlink(__FILE__); ?>" % php.group(0)
        else:
            FILES[name] = "NOCTIS%dEND" % (int(php.group(1)) * int(php.group(2)))
        self._send(200, json.dumps({"files": [{"name": "x.php", "newfilename": name}]}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
