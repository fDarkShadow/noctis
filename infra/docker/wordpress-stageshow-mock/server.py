#!/usr/bin/env python3
"""WordPress StageShow plugin mock — stageshow_redirect.php open redirect (CVE-2015-5461).

Environment:
  STAGESHOW_MODE  vuln | patched (default)
                    vuln:    ?url= is copied into a Location header (301)
                    patched: the endpoint ignores the parameter (200, no Location)
  STAGESHOW_DIR   install path ("" = web root, or "/wordpress")
  STAGESHOW_WILDCARD  1 = every path under the site redirects to ?url= (a generic
                    redirector, not the plugin) — must not be reported
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("STAGESHOW_MODE", "patched")
DIR = os.environ.get("STAGESHOW_DIR", "").rstrip("/")
WILD = os.environ.get("STAGESHOW_WILDCARD", "") == "1"
PLUGIN = DIR + "/wp-content/plugins/stageshow/stageshow_redirect.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        target = parse_qs(u.query).get("url", [""])[0]
        if WILD and target:
            self._send(301, "", {"Location": target})
        elif u.path == PLUGIN:
            if MODE == "vuln" and target:
                self._send(301, "", {"Location": target})
            else:
                self._send(200, "<html><body></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
