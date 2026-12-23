#!/usr/bin/env python3
"""WordPress with a theme whose "load more" AJAX action takes the query from the visitor (CVE-2026-74020 Koji,
CVE-2026-74021 Chaplin).

WPT_MODE   vuln: the query is obeyed | patched: a nonce is required, 403 "-1" without it
WPT_THEME  koji | chaplin
WPT_PREFIX directory WordPress lives under
WPT_AJAX   "off": theme installed but not active, the action is unknown (400 "0")
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("WPT_MODE", "patched") == "vuln"
THEME = os.environ.get("WPT_THEME", "koji")
PREFIX = os.environ.get("WPT_PREFIX", "")
AJAX = os.environ.get("WPT_AJAX", "on") == "on"
VERSIONS = {"koji": ("2.2.1", "2.2.2"), "chaplin": ("2.6.8", "2.6.9")}
STYLE = "/*\n\n\tTheme Name: %s\n    Text Domain: %s\n\tVersion: %s\n\n*/\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/themes/%s/style.css" % THEME:
            version = VERSIONS[THEME][0 if VULN else 1]
            return self._send(200, STYLE % (THEME.capitalize(), THEME, version), "text/css")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(raw)
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if not AJAX or form.get("action", [""])[0] != THEME + "_ajax_load_more":
            return self._send(400, "0")
        if not VULN:
            return self._send(403, "-1")
        try:
            query = json.loads(form.get("json_data", ["{}"])[0])
        except ValueError:
            query = {}
        if query.get("post__in") == [0]:
            return self._send(200, "")
        self._send(200, '<article class="preview preview-post post-1 type-post status-publish" id="post-1">'
                        "<h2>Hello world!</h2></article>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
