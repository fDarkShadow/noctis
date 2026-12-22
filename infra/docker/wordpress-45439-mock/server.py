#!/usr/bin/env python3
"""Realtyna WPL 5.1.0 / 5.2.0 mock: readme and agent listing. MODE: vuln, patched, blocked, other."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
README = "/wp-content/plugins/real-estate-listing-realtyna-wpl/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        version = "5.2.0" if MODE == "patched" else "5.1.0"
        name = "Some Other Plugin" if MODE == "other" else "Realtyna Organic IDX plugin + WPL Real Estate"
        return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == README:
            return self._readme()
        args = parse_qs(url.query)
        if url.path == "/" and args.get("wpl_format") == ["f:profile_listing:list"]:
            m = re.search(r"SLEEP\((\d)\)", args.get("wplorder", [""])[0])
            if m and MODE in ("vuln", "other"):
                time.sleep(int(m.group(1)))
            return self._send(200, '{"total_pages":1,"html":"<div class=\\"wpl_sort_options_container\\"></div>"}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
