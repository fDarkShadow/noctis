#!/usr/bin/env python3
"""dsIDXpress client-assist.php action XSS mock (CVE-2014-4521).

DSIDX4521_MODE: vuln (action printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints the plugin name and every query value unencoded, so the witness request is what rejects it)
DSIDX4521_BASE: WordPress base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DSIDX4521_MODE", "patched")
BASE = os.environ.get("DSIDX4521_BASE", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/dsidxpress"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>=== dsIDXpress ===\n<b>Warning</b>: %s</body></html>" % " ".join(params.values()))
        elif parts.path == PLUGIN + "/readme.txt":
            self._send(200, "=== dsIDXpress ===\nContributors: dsidx\nStable tag: 2.1.0\n")
        elif parts.path == PLUGIN + "/client-assist.php":
            action = params.get("action", "")
            if MODE != "vuln":
                action = html.escape(action)
            self._send(200, "<br />\n<b>Warning</b>:  Missing argument 1 for dsidxpress_assist(), unknown action '%s' in "
                            "<b>/var/www/wp-content/plugins/dsidxpress/client-assist.php</b> on line <b>7</b><br />\n" % action)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
