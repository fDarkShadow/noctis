#!/usr/bin/env python3
"""WP-Recall public searches (CVE-2024-32709).

RECALL_MODE: vuln (the OR condition of fs / group-name reaches SQL) or patched (the value is only searched).
RECALL_ALWAYS=1: every search lists a row (no difference between the conditions).
RECALL_README: version announced by the readme. RECALL_PAGES: "forum", "group" or "forum,group" (default both);
"none" serves no search page.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RECALL_MODE", "patched")
README = os.environ.get("RECALL_README", "16.26.5" if MODE == "vuln" else "16.26.6")
PAGES = os.environ.get("RECALL_PAGES", "forum,group")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/wp-content/plugins/wp-recall/readme.txt":
            return self._send(200, f"=== WP-Recall ===\nStable tag: {README}\n", "text/plain")
        for name, path, param, row, shell in (
            ("forum", "/forum/", "fs", '<div class="prime-topics-list"></div>', "prime-search-page"),
            ("group", "/group-page/", "group-name", '<div class="group-row"></div>', "rcl-groups"),
        ):
            if url.path == path and name in PAGES:
                hit = os.environ.get("RECALL_ALWAYS") == "1" or MODE == "vuln" and "OR 1=1" in q.get(param, [""])[0]
                return self._send(200, f'<div class="{shell}">{row if hit else ""}</div>')
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
