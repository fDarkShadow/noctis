#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("WPSIM_MODE", "patched") == "vuln"
# "data": a visitor-visible issue exists, so the injected UNION is built; "empty": it is not;
# "other": a WordPress without the plugin
VARIANT = os.environ.get("WPSIM_VARIANT", "data")
PREFIX = os.environ.get("WPSIM_PREFIX", "")

README = """=== Project Management, Bug and Issue Tracking Plugin - Software Issue Manager ===
Contributors: emarket-design
Stable tag: %s

== Description ==
Issue tracker.
""" % ("5.0.1" if VULN_MODE else "5.1.0")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + "/wp-content/plugins/software-issue-manager/readme.txt" and VARIANT != "other":
            return self._send(200, README, "text/plain")
        search = parse_qs(url.query).get("s")
        if url.path == PREFIX + "/" and search:
            page = "<h1>Search results</h1><p>You searched for %s</p>" % search[0].replace("<", "&lt;")
            if VULN_MODE and VARIANT == "data" and "UNION SELECT" in search[0] and "CONCAT(0x6e6f63746973,7*191)" in search[0]:
                page += "<h2>noctis1337</h2>"
            return self._send(200, page)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
