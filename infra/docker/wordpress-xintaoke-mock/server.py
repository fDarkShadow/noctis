#!/usr/bin/env python3
"""Xintaoke (wp-xintaoke) login box mock, CVE-2025-23637.

XT_MODE: vuln (the box prints the decoded url unescaped), patched (escaped), blocked (admin-ajax refused,
only the readme answers) or inactive (admin-ajax answers 0, the files are still served)."""
import base64
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/wp-xintaoke/Readme.txt":
            self._send(200, "=== Plugin Name ===\nContributors: fxy060608\nStable tag: 1.1.4\n\n== Description ==\n", "text/plain")
        elif url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["xt_ajax_login_box"]:
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            if MODE == "inactive":
                return self._send(400, "0")
            link = base64.b64decode(query.get("url", [""])[0]).decode("latin-1")
            if MODE != "vuln":
                link = html.escape(link)
            self._send(200, '<div class="row-fluid"><a target="_top" href="%s">go</a>'
                            '<div id="X_Login-Error" class="alert hide"></div></div>' % link)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
