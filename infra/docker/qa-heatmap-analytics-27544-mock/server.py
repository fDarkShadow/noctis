#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("QA_MODE", "patched")
README = "=== QA Assistants - Driven by data ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Changes.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        prefix = "/blog" if MODE == "subdir" else ""
        if url.path == prefix + "/wp-content/plugins/qa-heatmap-analytics/readme.txt":
            version = "5.2.0.1" if MODE in ("patched", "catchall", "slow") else "5.2.0.0"
            text = README % (version, version)
            if MODE == "other":
                text = "=== Some Other Plugin ===\nStable tag: 1.0\n"
            return self._send(200, text)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
