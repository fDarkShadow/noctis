#!/usr/bin/env python3
"""Madara WordPress theme mock (CVE-2025-4524, madara_load_more template include).

MADARA_MODE  vuln      2.2.2: the template parameter is included
             blog      2.2.2 on a site without manga: only the "post" query returns a post
             patched   2.2.2.1: the template parameter is ignored
             hidden    2.2.2 behind a filter that blocks the request (version only)
             other     another theme whose admin-ajax.php includes anything
             catchall  every request returns the password file
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MADARA_MODE", "patched")
DIR = os.environ.get("MADARA_DIR", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "/*\nTheme Name: Madara\nVersion: 2.2.2\n*/\n" + PASSWD)
        if self.path == DIR + "/wp-content/themes/madara/style.css" and MODE != "other":
            version = "2.2.2.1" if MODE == "patched" else "2.2.2"
            return self._send(200, "/*\nTheme Name: Madara\nVersion: %s\n*/\n" % version, "text/css")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE == "catchall":
            return self._send(200, PASSWD)
        if self.path != DIR + "/wp-admin/admin-ajax.php" or form.get("action") != ["madara_load_more"]:
            return self._send(400, "0")
        if MODE == "hidden":
            return self._send(403, "Forbidden")
        template = form.get("template", [""])[0]
        found = form.get("vars[post_type]", [""])[0] in (("post",) if MODE == "blog" else ("wp-manga", "post"))
        if MODE in ("vuln", "blog", "other") and found and "plugins" in template and template.endswith("/etc/passwd"):
            return self._send(200, PASSWD)
        self._send(200, "<div class=\"page-listing-item\"></div>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
