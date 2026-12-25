#!/usr/bin/env python3
"""Smart Product Review mock (CVE-2021-4455), after the public proof of concept. Nothing is stored.

vuln      sprw_file_upload_action answers visitors.
blog      same, WordPress under /blog with a 1.0.4 readme.
patched   readme shows 1.0.5 (hypothetical fixed release), action still answers.
absent    plugin not installed: WordPress answers 0.
guarded   the action replies No script kiddies please!!
catchall  every address answers 200 (must stay clean).
"""
import os
import re
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SPR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "<html>welcome</html>")
        base = "/blog" if MODE == "blog" else ""
        if url.path == base + "/wp-content/plugins/smart-product-review/readme.txt" and MODE in ("blog", "patched"):
            return self._send(200, "=== Smart Product Review ===\nStable tag: %s\n" % ("1.0.5" if MODE == "patched" else "1.0.4"), "text/plain")
        if url.path != base + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if parse_qs(url.query).get("action", [""])[0] != "sprw_file_upload_action" or MODE == "absent":
            return self._send(400, "0")
        if MODE == "guarded":
            return self._send(200, "No script kiddies please!!")
        self._send(200, '{"success":false,"msg":"No file"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
