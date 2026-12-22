#!/usr/bin/env python3
"""Simple File List 6.3.7 / 6.3.8 mock. MODE: vuln, patched (refuses visitors), managed (patched with
front-end management on), nolist (vuln, no page shows a list), front (vuln,
list on the front page only), other."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/simple-file-list/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "Simple File List"
            version = "6.3.8" if MODE in ("patched", "managed") else "6.3.7"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        if url.path == "/index.php" and "rest_route=/wp/v2/pages" in url.query and MODE not in ("nolist", "front"):
            html = '<span class="eeHide" id="eeSFL_ActionNonce">0123456789</span>'
            return self._send(200, json.dumps([{"content": {"rendered": html}}]), "application/json")
        if url.path == "/" and MODE == "front":
            return self._send(200, '<span class="eeHide" id="eeSFL_ActionNonce">0123456789</span>', "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        get = lambda k: form.get(k, [""])[0]
        if self.path != "/wp-admin/admin-ajax.php" or get("action") != "simplefilelist_edit_job":
            return self._send(400, "0")
        if get("eeSecurity") != "0123456789":
            return self._send(200, "ERROR 98")
        if MODE == "patched":
            return self._send(200, "")
        # The mock never touches a file: it only words the "not found" answer.
        sub = "" if MODE == "managed" else unquote(get("eeSubFolder"))
        self._send(200, "Unknown Item:/var/www/html/wp-content/uploads/simple-file-list/" + sub + get("eeFileName"))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
