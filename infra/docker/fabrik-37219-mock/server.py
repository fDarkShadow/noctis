#!/usr/bin/env python3
"""Fabrik image element onAjax_files (CVE-2020-37219).

FABRIK_MODE  vuln        lists the images of a ".." folder
             patched     answers [] for it (3.9.1 behaviour)
             everywhere  same list for every folder, existing or not
             other       a site without Fabrik (404)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FABRIK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if MODE == "other" or url.path != "/index.php" or q.get("method") != ["onAjax_files"]:
            return self._send(404, "Not found", "text/plain")
        folder = q.get("folder", [""])[0]
        names = []
        if MODE == "everywhere" or (MODE == "vuln" and folder == "images/../media/jui/img"):
            names = ["ajax-loader.gif", "alpha.png", "glyphicons-halflings-white.png"]
        items = [{"value": n, "text": n, "disable": False} for n in names]
        self._send(200, json.dumps(items, separators=(",", ":")), "text/html; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
