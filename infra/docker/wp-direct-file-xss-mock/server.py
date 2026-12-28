#!/usr/bin/env python3
"""WordPress plugin files that answer on their own and print a request parameter
(CG Button, CVE-2025-23632; WP Database Audit, CVE-2025-23633).

DFX_MODE: vuln (parameter printed raw), patched (escaped), echo (every URL answers 200 and repeats the
request), other (another product).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DFX_MODE", "patched")
CG = "/wp-content/plugins/content-glass-button/templates/CustomizeButtonScript.php"
DB = "/wp-content/plugins/database-audit/views/show_changes/index.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, self.path)
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        query = parse_qs(url.query)

        def param(name):
            value = query.get(name, [""])[0]
            return value if MODE == "vuln" else html.escape(value)

        if url.path == CG:
            return self._send(200, "function ready(){\n\tvar params = {'type':'button', 'label':'%s', 'draggable': true};\n"
                                   "\tdiv.setAttribute('cg', JSON.stringify(params));\n}\n" % param("label"))
        if url.path == DB:
            # The real view dies on the first WordPress object after printing the header.
            return self._send(500, '<div class="wrap">\n    <h2>Changelogs <a href="?page=%s" class="add-new-h2">Back</a></h2>\n'
                              % param("page"))
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
