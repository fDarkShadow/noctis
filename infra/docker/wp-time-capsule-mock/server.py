#!/usr/bin/env python3
"""WP Time Capsule mock: vuln (1.22.29), patched (1.22.30) or other (no plugin).

WPTC_VERSION overrides the announced release. From 1.20.6 to 1.21.15 a POST holding IWP_JSON_PREFIX returns login cookies.
WPTC_BRIDGE serves the staging helper: raw (reflects the upgrade type), escaped, blocked (refuses to run), catchall
(every path echoes the decoded request data as plain text).
WPTC_MODE=cookies answers every request with such a cookie (the control request must rule it out)."""
import base64
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WPTC_MODE", "patched")
DIR = os.environ.get("WPTC_DIR", "")
BRIDGE = os.environ.get("WPTC_BRIDGE", "")
HELPER = "/wp-content/plugins/wp-time-capsule/Pro/Staging/bridge/bridge.php"
FILE = "/wp-content/plugins/wp-time-capsule/readme.txt"
VERSION = os.environ.get("WPTC_VERSION") or ("1.22.30" if MODE == "patched" else "1.22.29")
README = ("=== Backup and Staging by WP Time Capsule ===\n\nContributors: WPTimeCapsule\nStable tag: "
          + VERSION + "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookie(self):
        self.send_response(200)
        self.send_header("Set-Cookie", "wordpress_logged_in_0a1b2c=NOCTIS_PLACEHOLDER%7C1%7Cx; path=/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        old = (1, 20, 6) <= tuple(int(x) for x in VERSION.split(".")) < (1, 21, 16)
        if MODE == "cookies" or (MODE != "other" and old and b"IWP_JSON_PREFIX" in data):
            self._cookie()
        else:
            self._send(200, "<html></html>", "text/html")

    def _bridge(self):
        url = urlsplit(self.path)
        data = base64.b64decode(parse_qs(url.query).get("data", [""])[0]).decode()
        if BRIDGE == "catchall":
            return self._send(200, data + "Array<WPTCHEADER>")
        if url.path != DIR + HELPER:
            return self._send(404, "Not Found")
        if BRIDGE == "blocked":
            return self._send(200, "Invalid request.", "text/html; charset=UTF-8")
        match = re.search(r's:4:"type";s:\d+:"(.*?)";s:12:', data)
        kind = match.group(1) if match else ""
        if BRIDGE == "escaped":
            kind = html.escape(kind)
        self._send(200, kind + "Array\n(\n)\n<WPTCHEADER>Tjs=</ENDWPTCHEADER>", "text/html; charset=UTF-8")

    def do_GET(self):
        if BRIDGE and "?data=" in self.path:
            return self._bridge()
        if MODE == "cookies" and self.path == "/":
            self._cookie()
        elif MODE != "other" and self.path.split("?")[0] == DIR + FILE:
            self._send(200, README)
        elif self.path == DIR + "/":
            self._send(200, "<html></html>", "text/html")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
